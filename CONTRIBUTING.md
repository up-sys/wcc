# Contributing to Web Check CLI

## Report a bug or suggest a feature

Open a [GitHub issue](https://github.com/up-sys/wcc/issues). For a bug report,
include the output of `wcc --version`, your operating system and architecture,
the command you ran, and what you expected and observed. Remove credentials
and private hostnames from commands and output before sharing them.

Report suspected security vulnerabilities privately using the contact in
[SECURITY.md](SECURITY.md).

## Build and test locally

Install the .NET SDK specified in [global.json](global.json). Run these
commands from the repository root.

```sh
dotnet build Wcc.slnx --configuration Release
dotnet test --solution Wcc.slnx --no-restore --configuration Release
dotnet run --project Wcc/Wcc.csproj -- --help
```

The TLS tests start local listeners and create temporary test certificates.
Run them in an environment that allows those operations.

## Continuous integration

Two CI systems run with different responsibilities. GitHub Actions runs the
regression tests and verifies the release packages on every supported
platform for pushes and pull requests. GitLab CI builds on `main` and runs
the SonarQube analysis. A pull request is green when the GitHub Actions
checks pass; the GitLab pipeline is informational for `main` only.

## Submit a pull request

Open the pull request against `main`. Describe the change, how you verified
it, and link any related issue. Add or update a regression test when changing
behavior covered by the test suite. Update [README.md](README.md) when a
change affects command-line options or documented output.
