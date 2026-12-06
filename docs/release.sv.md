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

## Experimentell förhandsutgåva
Arbetsflödet `Community prerelease` (`.github/workflows/community-prerelease.yml`) publicerar en förhandsutgåva av en **redan befintlig** semver-tagg. Det startas bara manuellt, skapar aldrig taggen, märker utgåvan som förhandsutgåva och inte som senaste, och laddar inte upp något till ett paketregister. `Community CI` ovan är fortfarande skrivskyddat; bara förhandsarbetsflödet har skrivrättigheter, och bara de tre som publiceringen behöver (`contents`, `id-token`, `attestations`).

För den som publicerar:

1. Taggen ska heta `v` plus paketets version, till exempel `v0.1.0` för `0.1.0`. Pusha taggen och vänta tills `Community CI` har lyckats för just den commiten (taggpushen startar den, och en lyckad körning av samma commit på en gren räknas också).
2. Starta `Community prerelease` med taggen som "Use workflow from" och samma tagg som indata. Första jobbet vägrar annars och kontrollerar att en lyckad `community.yml`-körning finns för exakt den commiten.
3. Andra jobbet bygger och testar paketen, skriver `SHA256SUMS` och `release-provenance.json`, signerar dem med `actions/attest-build-provenance` (publik Sigstore) och verifierar signaturen med `cosign` mot taggens exakta arbetsflödesidentitet innan något publiceras.
4. Utgåvan skapas som **utkast**. Filnamn och SHA-256 jämförs med GitHubs uppladdade tillgångar innan utkastet publiceras. En omkörning kan fortsätta ett eget märkt utkast för samma commit, men ändrar inte en redan publicerad utgåva eller en annan utgivares utkast. Slutligen hämtas tillgångarna utan inloggning och verifieras på nytt mot taggens utgivaridentitet.

## Verifiera en hämtad förhandsutgåva utan konto
Hämta alla filer från utgåvan till en katalog (de är inte nästlade): `manifest.json`, källpaketet, wheelen, `SHA256SUMS`, `release-provenance.json` och `attestation.sigstore.json`. Hasharna kontrolleras med `sha256sum -c SHA256SUMS` i katalogen. Det binder filerna till varandra men visar inte vem som gjorde dem.

Utgivaren kontrolleras mot den publika transparensloggen med `cosign` 3, utan GitHub-konto och utan token. Hämta källträdet för samma tagg från utgåvasidan (verktyget finns i trädet) och kör, med `v0.1.0` utbytt mot taggen du hämtade:

```sh
python3 -m tools.release_provenance verify ./release --tag v0.1.0
```

Kommandot kontrollerar hash, att taggen är paketets version och att varje fil ingår i attesten från arbetsflödet `ashsolei/ots-cert-community` på **exakt den taggen**, för manifestets commit. Utan `--tag` kräver det `--hashes-only`, som bara kontrollerar hash och bindningar och skriver att utgivaren inte är kontrollerad. Samma kontroll för en fil med `cosign` direkt:

```sh
cosign verify-blob-attestation \
  --bundle attestation.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/ashsolei/ots-cert-community/.github/workflows/community-prerelease.yml@refs/tags/v0.1.0 \
  --certificate-github-workflow-sha "$COMMIT" \
  --type https://slsa.dev/provenance/v1 \
  manifest.json
```

`COMMIT` är manifestets `commit`. Upprepa för varje fil i `SHA256SUMS`. En attest från en annan tagg, en gren eller ett annat repo godkänns inte. Attesten säger vilken arbetsflödeskörning som gjorde filerna, inte att koden är granskad eller att signaturkonstruktionen är lämplig för produktion: den är experimentell.
