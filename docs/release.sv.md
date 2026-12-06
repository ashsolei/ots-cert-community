# Releasepaket för OTS Cert Community
Det här frivilliga arbetsflödet bygger och kontrollerar ett källpaket (`.tar.gz`) och en wheel (`.whl`) av `ots-cert`. Det publicerar ingenting och kräver inga nycklar eller plånböcker.

## Bygg offline
Kör från ett Git-utcheckat exemplar på ett POSIX-system med Git, `sh` och Python 3.12 (eller Python 3.11 med uppdaterade `tarfile`-filter). Bygget behöver `venv` samt `ensurepip` eller system-pip med stödet `--python`. Förbered en betrodd lokal katalog med en setuptools-wheel som uppfyller kravet i `[build-system].requires` i den valda commitens `pyproject.toml`.

```sh
python3 tools/release_bundle.py build ./ots-release --ref HEAD \
  --no-index --find-links /sokvag/till/wheelhouse
```

`--ref` kan utelämnas (standard är `HEAD`) eller vara en tagg, gren eller commit. Verktyget låser referensen till ett fullständigt commit-ID innan det hämtar källfilerna; ospårade och ocommittade filer ingår inte. Bygg bara från en commit du litar på: arbetsflödet kör dess tester och paketeringskod. Målets överordnade katalog måste finnas, men målkatalogen får inte finnas.

Bygget kör hela testsviten både från det arkiverade källträdet och från källpaketet. Wheelen byggs från källpaketet och installeras i en ny miljö för `tools/check-wheel.sh`, som använder tillfälliga testdata och kontrollerar att wheelen bara innehåller paketen `otscert` och `round4` och kommandot `ots-cert`. När alla tre kontroller har passerat får målet de båda paketen och `manifest.json` med distributionsnamn, filnamn, byteantal, SHA-256, fullständigt commit-ID och namnen på kontrollerna. Manifestet placeras sist och bygget skriver ut dess SHA-256.

## Verifiera och inspektera
`verify` behöver bara releasekatalogen och en betrodd kopia av `tools/release_bundle.py` (Python 3.10+ på POSIX). Det packar inte upp, installerar eller kör paketen.

```sh
python3 tools/release_bundle.py verify ./ots-release
python3 tools/release_bundle.py verify ./ots-release --manifest-sha256 "$MANIFEST_SHA256"
```

`MANIFEST_SHA256` ska komma från en separat betrodd kanal. Utan den kontrollen upptäcker verifieringen saknade, extra eller ändrade filer i förhållande till manifestet, men någon kan ersätta både paketen och manifestet. Ett betrott manifestvärde är inte en signatur, och arbetsflödet lovar inga reproducerbara byggen.

## Kontroll på GitHub
Arbetsflödet `Community CI` (`.github/workflows/community.yml`) kör testerna på Python 3.10–3.14 vid grenpush, taggpush av formen `v*`, pull request eller manuell start. När de lyckas bygger det paketen och verifierar manifestet mot körningens commit. Artefakten heter `ots-release-bundle-<commit>-attempt-<n>` och innehåller `bundle/` och `release-record.txt`. Jämför commit-ID och manifestets SHA-256 med körningens sammanfattning och kör `verify` enligt ovan. Arbetsflödet publicerar ingen release och signerar ingenting.
