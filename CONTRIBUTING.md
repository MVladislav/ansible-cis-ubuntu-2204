# Contributing

Thanks for considering a contribution to `ansible-cis-ubuntu-2204`.

## Development setup

Use the Python version listed in this repository's CI workflow. Keep tools and
project dependencies inside a virtual environment; this avoids system Python
installation restrictions.

```sh
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install --upgrade pip
python3 -m pip install -r requirements-dev.txt
uv pip install -r requirements.txt
ansible-galaxy collection install -r requirements.yml
prek install
```

## Checks

A `default` alias points to this role's newest supported Ubuntu scenario. Bare
`molecule test` runs that scenario; pass `-s <scenario>` to choose another. CI
runs every supported scenario.

Run the checks locally:

```sh
prek run --all-files
ansible-lint
yamllint .
molecule test -s ubuntu2204
```

Molecule scenarios require Docker. CI runs each listed scenario. Report only
the scenarios you ran locally.

## Pull requests

Keep changes focused, update the README when supported platforms or usage
change, and describe the checks you actually ran. Never include credentials,
private keys, or unredacted secret-bearing logs.
