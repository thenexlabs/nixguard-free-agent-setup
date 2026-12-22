#!/bin/bash
# After a normal setup on THIS throwaway machine (.github/workflows/install-test.yml): the setup again with NixGuard's
# downloads blocked, then with the agent's installer blocked too. It must say what is missing, and must not take the old
# agent away when it cannot bring a new one.
set -u
root=$([ "$RUNNER_OS" = macOS ] && echo /Library/Ossec || echo /var/ossec) failed=0
check() { if eval "$2"; then echo "PASS $1"; else echo "FAIL $1"; failed=1; fi; }
setup() {
    # shellcheck disable=SC2024 # the log is the runner's own
    sudo bash /tmp/setup.sh 127.0.0.1 ci-endpoint 0123456789abcdef01234567 --requires-encryption --soc2 --agent-key "$KEY" > setup.log 2>&1
    code=$?; echo "--- exit $code"; tail -25 setup.log
}
running() { for _ in $(seq 20); do pgrep -x wazuh-agentd >/dev/null && return; sleep 2; done; return 1; }

echo '127.0.0.1 raw.githubusercontent.com' | sudo tee -a /etc/hosts >/dev/null
setup
check "without NixGuard's downloads the agent is still set up" "[ $code = 0 ] && running"
check "the setup says it is not complete" "grep -q 'not complete' setup.log && ! grep -q 'started successfully\|complete and running' setup.log"
check "and names what is missing" "grep -q 'remove-threat.sh: ' setup.log && grep -q 'sca_soc2' setup.log"
check "no empty script is left behind" "[ -z \"\$(sudo find $root/active-response $root/ruleset/sca -type f -size 0)\" ]"

echo '127.0.0.1 packages.wazuh.com' | sudo tee -a /etc/hosts >/dev/null
pid=$(pgrep -x wazuh-agentd)
setup
check "without the agent's installer the setup stops" "[ $code = 1 ] && grep -q 'could not download the agent' setup.log"
check "and the old agent keeps running" "[ \"\$(pgrep -x wazuh-agentd)\" = '$pid' ]"
sudo sed -i.bak '/^127.0.0.1 \(raw.githubusercontent\|packages.wazuh\).com$/d' /etc/hosts
exit $failed
