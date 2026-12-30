Output assets/demo.gif
Set Shell "bash"
Set FontSize 14
Set Width 980
Set Height 520
Set Theme "Catppuccin Mocha"
Set Padding 18

Type "pytest -q services/ai-worker/tests/test_policy_gitops.py"
Enter
Sleep 3s
Type "grep -E 'max_retries|cooldown_seconds|mode:' k8s/autoremediationpolicy.yaml"
Enter
Sleep 2s
Type "cd services/producer && go test -race ./... && echo 'self-healing-cloud-agent ready!'"
Enter
Sleep 3s
