# Security policy

## Reporting a vulnerability

Please report security problems privately: open the **Security** tab of this
repository and choose **Report a vulnerability**. Do not open a public issue.

Reports are read within a few days. Fixes go to the `main` branch; there are
no maintained release branches.

## Deliberately vulnerable code

ShadowPot's bait credentials in `docker/security/shadowpot/config.yaml` and the attack-range scenarios are intentional. They are not bugs. Do report it if one of them can reach
beyond its intended scope, for example a test target that listens on a public
interface by default or a fixture that leaks a real credential.
