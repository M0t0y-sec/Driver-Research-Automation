# Security Policy

## Reporting a vulnerability in DRA

Report security problems in this repository privately through GitHub's
Security Advisories:

<https://github.com/M0t0y-sec/Driver-Research-Automation/security/advisories/new>

Please do not open a public issue for a security problem. Include the
affected component, reproduction steps and the impact you expect. Do not
attach real third-party driver binaries, crash dumps from systems you do
not own, or weaponized exploit code.

## Scope

In scope:

- the DRA server (`server/`) and its API
- the web console (`web/`)
- the `DraTestDriver` lab fixture (`lab/dra-test-driver/`)
- repository automation and tooling

Out of scope: defects in third-party drivers you research with DRA. Report
those to the vendor or through the relevant coordinated disclosure
programme.

## Handling secrets

DRA reads API keys and lab settings from environment variables. Never
commit a real key; `server/.env.example` is the reference template. If a
key is exposed, revoke and rotate it first, then report the exposure
privately.

## Authorized use

DRA is designed for authorized security research on drivers you own, are
contracted to test, or are coordinating disclosure on, inside isolated
VMs you control. Using it against systems without permission violates the
intended use and may be illegal. Findings produced by DRA are candidates
for human review; follow coordinated vulnerability disclosure and keep
weaponized exploit material out of shared reports.
