<img src=".github/logo.svg" width="72" height="72" alt="">

# scopewall

Runs a program so that it cannot reach any network address outside an agreed list, and proves that afterwards.

Not released yet.

## Install and update

Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/umpty/install/main/install.sh | sh -s -- scopewall
```

Windows:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/umpty/install/main/install.ps1))) -Name scopewall
```

Run the same command again to update. With Homebrew: `brew install umpty/tap/scopewall` and `brew upgrade`.

## Usage

```sh
scopewall
```

## Development

```sh
make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
