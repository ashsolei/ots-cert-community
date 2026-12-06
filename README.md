# OTS Cert Community

Signera en fil en gång och verifiera den mot en publik nyckel som mottagaren redan litar på. OTS Cert arbetar på filens **exakta byte** och skapar en fristående signatur. För en certifikatfil verifierar det därför filens integritet under den betrodda engångsnyckeln, inte certifikatets utfärdare, giltighetstid eller X.509-kedja.

*In English:* a local CLI (`ots-cert`) and Python API that sign the exact bytes of a file once, with a one-time key, and verify the detached signature against a public key the recipient already trusts. The signature construction is experimental.

Community är ett lokalt CLI och ett Python-API för Unix, med Python 3.10+ och enbart standardbiblioteket. Det omfattas av [Apache-2.0](LICENSE), även för kommersiell användning. Version 0.1.0 är [ännu inte publicerad](CHANGELOG.md).

`ADJUSTED` är ett forskningsformat, inte en standardiserad produktionssignatur. En framtida produkt med krav på hashbaserade engångssignaturer ska använda en separat, standardiserad profil; den är inte en del av 0.1.

## Prova

Från en klon på Unix med Python 3.10+:

```sh
sh examples/community-demo.sh
```

Demot skapar en engångsnyckel, signerar en fil, verifierar originalet och visar att ändrade byte och en andra signering nekas. Det använder en tillfällig privat katalog. För att installera kommandot:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
ots-cert --help
```

[Community-handboken](docs/community.sv.md) visar hur du delar nyckeln **före** meddelandevalet. Produkten använder den plana `ADJUSTED`-profilen: en publik nyckel på 32 byte, en signatur på 1 696 byte och högst 1 MiB rådata per fil. En signeringsnyckel förbrukas i en SQLite-transaktion innan signaturen räknas ut. Kopiera inte plånboken eller återställ den från en ögonblicksbild; det kan återaktivera en redan använd nyckel.

## Underlag och tester

```sh
python3 -m unittest discover
python3 -m round4.benchmark
python3 -m examples.verify_vector
```

Signaturkonstruktionen är **experimentell**. Läs [produktens säkerhetsgränser](docs/product-security.sv.md), [forskningsresultaten](docs/forskning.sv.md) och [säkerhetsargumentets avgränsning](docs/sakerhet.md). [Produktkontraktet](docs/product-contract.md) beskriver format, gränser och avslutningskoder. [Releaseguiden](docs/release.sv.md) beskriver hur källpaket och wheel byggs och kontrolleras och hur en signerad förhandsutgåva verifieras utan konto, och [instruktionerna för bidrag](CONTRIBUTING.md) hur du kör testerna. Rapportera sårbarheter enligt [säkerhetspolicyn](SECURITY.md).
