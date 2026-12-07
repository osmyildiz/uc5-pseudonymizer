# UC5 local pseudonymizer

The raw table stays on your machine. This tool replaces IP, MAC and e-mail addresses, and other identifiers you
choose, with keyed tokens, and writes a new file. You read the new file, check it with the separate checker, and
only then decide whether to upload it. The tool itself never uploads anything.

## The easy way: the browser page (no install)

Double-click `uc5_pseudonymize.html`. It opens in your web browser; nothing is installed and no Python is needed.
Four steps on the page: make or choose your key, choose your CSV file, check the action for each column, then save
the pseudonymized table and its report. Tested so far in Chrome on macOS only.

The page has no network permission: its first lines forbid every connection (a Content-Security-Policy with
`default-src 'none'`), and you can turn the network off before you use it. For the same key it writes the same
table, byte for byte, as `uc5_pseudonymize.py` of the same version (a test compares the two). Its report has the
same fields, except that its `tool` line says `uc5_pseudonymize_page` and it has no `tool_sha256_self_reported`
line. The key file is the same file, so you can switch between the two.

The page's key: on first use it makes the key and your browser saves it, usually in Downloads. Move it into its own
folder (for example `UC5-key` in Documents) and choose it on the page from there; the page asks for this before it
goes on. Unlike the command-line tool, the page cannot check where you keep the key.

## Files

| File | What it is |
|---|---|
| `uc5_pseudonymize.py` | The tool: one Python file, standard library only, no network module. |
| `uc5_pseudonymize.html` | The same tool as a page that runs in the browser: no install, no network. |
| `uc5_check.py` | An independent checker, about 30 lines: lists every IPv4, MAC and e-mail address in a file. |
| `tests/test_pseudonymizer.py` | The tests (`python3 -m unittest discover -s tests`; on Windows `py -m unittest discover -s tests`). |
| `.github/workflows/` | `test.yml` runs the tests on Linux, Windows and macOS; `release.yml` builds each release and its attestation. |

## Check that your copy is the one GitHub built

Each release (Releases page) is built by `release.yml` on GitHub's servers, not on anyone's laptop. GitHub signs
a build attestation: a record that the zip, the two Python files and the page were made by that workflow, from this
repository, at the commit the release tag points to. Check it with the GitHub command line tool (`gh`; this
needs a GitHub login), naming the workflow and the tag, so that an attestation from any other workflow or
branch is refused:

```bash
gh attestation verify uc5-pseudonymizer-v0.3.1.zip --repo osmyildiz/uc5-pseudonymizer --signer-workflow osmyildiz/uc5-pseudonymizer/.github/workflows/release.yml --source-ref refs/tags/v0.3.1 --deny-self-hosted-runners
```

The signed attestation itself is also on the release page (`attestation.jsonl`), so it can be kept with the file.

What this proves: the file was built from the code in this repository at the tagged commit. What it does not
prove: that the code is harmless, or that the tagged commit is on `main`. For that, read `uc5_pseudonymize.py`
at that tag (standard library only, no network module).

You can also compare the SHA-256 of each file with `SHA256SUMS.txt` on the release page: `shasum -a 256 FILE` on
macOS, `sha256sum FILE` on Linux, `Get-FileHash FILE` in Windows PowerShell (it prints upper case; compare
ignoring case).

## Run it with the network cut off by the operating system

Run the tool in a container that has no network. There, the operating system, not our code, blocks every
connection, so nothing can be sent **during the run**. What leaves your site is the output file, which you upload
yourself. What is **in** that file is covered by the attestation above, by reading the code, and by checking the
output (next section).

The image is pinned by its digest, so the Python that runs the tool cannot change under the same name.

macOS and Linux:

```bash
mkdir -p in out && mkdir -p -m 700 ~/UC5-key && cp mydata.csv in/
IMG=python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD":/app:ro -v "$PWD/in":/in:ro -v "$PWD/out":/out -v ~/UC5-key:/key \
  "$IMG" python /app/uc5_pseudonymize.py propose /in/mydata.csv --out /out
# read out/mydata.plan.json; change any column's action (token, drop, shift, keep)
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD":/app:ro -v "$PWD/in":/in:ro -v "$PWD/out":/out -v ~/UC5-key:/key \
  "$IMG" python /app/uc5_pseudonymize.py apply /in/mydata.csv --plan /out/mydata.plan.json --out /out --key /key/pseudonym.uc5key
python3 uc5_check.py out/mydata_pseudonymized.csv
```

Windows PowerShell with Docker Desktop (not tested yet):

```powershell
New-Item -ItemType Directory -Force in, out, "$env:USERPROFILE\UC5-key" | Out-Null; Copy-Item mydata.csv in\
$IMG = "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
docker run --rm --network none -v "${PWD}:/app:ro" -v "${PWD}\in:/in:ro" -v "${PWD}\out:/out" -v "$env:USERPROFILE\UC5-key:/key" $IMG python /app/uc5_pseudonymize.py propose /in/mydata.csv --out /out
docker run --rm --network none -v "${PWD}:/app:ro" -v "${PWD}\in:/in:ro" -v "${PWD}\out:/out" -v "$env:USERPROFILE\UC5-key:/key" $IMG python /app/uc5_pseudonymize.py apply /in/mydata.csv --plan /out/mydata.plan.json --out /out --key /key/pseudonym.uc5key
py uc5_check.py out\mydata_pseudonymized.csv
```

- `--network none`: the container has no route out.
- `/in` is mounted read-only.
- `--user` (macOS and Linux) makes the key and the output yours, not root's.
- The key folder is separate from the output folder.

Windows Sandbox (Windows Pro or Enterprise) can do the same with networking disabled in its `.wsb` file. That is
not tested yet.

Without a container, you can read the tool and run it directly with Python 3.10 or later (the tests run on
Linux, Windows and macOS with 3.10, 3.12 and 3.13): `python3 uc5_pseudonymize.py propose mydata.csv --out out`.

## Check the output yourself

```bash
python3 uc5_check.py out/mydata_pseudonymized.csv
grep -nE '([0-9]{1,3}\.){3}[0-9]{1,3}|([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|([0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z0-9.-]+' out/mydata_pseudonymized.csv
```

No output from `grep`, and "No IPv4, MAC or e-mail address found." from the checker, mean none is left.

## The key

- The key is made on first use, in `~/UC5-key/pseudonym.uc5key`, and is readable by you only.
- Use the same key for all your files, so one device keeps one token.
- On Windows the key file is private through your user profile's access list, not through file modes.
- Keep the key; never upload it. With it, you can re-identify your tokens. Without it, nobody can, including us.

## Find the device behind a code

A code cannot be turned back into an address. With the key, you make the codes of the addresses you know and
compare. Put your devices' addresses in a text file, one per line, then:

```bash
python3 uc5_pseudonymize.py lookup my_devices.txt                          # value,code for each line
python3 uc5_pseudonymize.py lookup my_devices.txt --find ip_8972b46f3e7eb6f1  # which line gives this code
```

On the page: choose your key, then use "Find the device behind a code" (paste the list or choose the file) and save
the result as `device_codes.csv`. Both give the code a token column gets in `apply`. Lookup never makes a key: a
new key could not match any earlier code. The list links codes to your devices: keep it with your key and never
upload it.

## Limits

- This is pseudonymization, not anonymization. The output can still be personal data under GDPR.
- In a token column, a cell that holds anything besides addresses and separators (a name next to an address, an
  address with a port) becomes one token as a whole.
- Not found anywhere: IPv6 addresses, e-mail addresses with no dot in the domain (`user@localhost`), and MACs
  with no separator, except when such a MAC is alone in a token column's cell.
- In the columns you keep, a name is found only if a token column held the same name, with at least 3 characters.
  Names that only appear in a kept column or in free text are not found. Drop free text.
- A five-part dotted number (`1.2.3.4.5`) reads as an address with a port; a Cisco-style MAC made only of
  digits (`1234.5678.9012`) is not found.
- The checker finds address-shaped values only.
- A time column is shifted only if it holds epoch seconds, epoch milliseconds or ISO 8601 dates; anything else
  (such as `20240101`) is refused, so you drop or keep it yourself. Python 3.9 and 3.10 also refuse some ISO
  forms that later versions accept (an offset written `+0000`); such a cell is refused, never shifted wrongly.
- Kept cells keep their text, but the CSV is rewritten in UTF-8 with `\n` line ends and minimal quoting.
- Ports, the traffic pattern and the time of day can still point to a device.
- The time shift is a whole number of days; one known event in the data reveals it.
