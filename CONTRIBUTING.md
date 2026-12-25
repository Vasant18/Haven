# Contributing

Haven is Go 1.27 and the standard library, plus [ARK](https://github.com/Vasant18/ARK)
as a library. Please keep it that way.

```sh
make test             # go vet and go test -short ./...
go test ./...         # adds the evaluation's full matrix (about a minute)
go test -race -short ./...   # before you send a change
```

The scripts in `scripts/` run real processes on local ports. [RUNNING.md](RUNNING.md)
lists the ports each one uses. They install ARK at the version `go.mod` names.

## Working on ARK and Haven together

Haven depends on a tagged release of ARK (`go.mod` names it). To change ARK and try
the change in Haven, put the repositories side by side and use a workspace file that
is not committed:

```sh
cd ~/src            # ARK and Haven cloned here
go work init ./Haven ./ARK
```

`go.work` is in `.gitignore`.

## Changes

- Small and focused, with a test that fails without the change.
- Describe what changed and why in the commit subject, in plain words.
- Security issues: see [SECURITY.md](SECURITY.md).
