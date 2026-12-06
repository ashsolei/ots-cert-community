# OTS Cert Community: signera en fil en gång

Du behöver Unix, Python 3.10+ och ett lokalt filsystem. Kör blocken i samma skal. Från projektroten i en utcheckning, välj:

```sh
ots() { python3 -m otscert "$@"; }
```

Om `ots-cert` redan är installerat, välj i stället:

```sh
ots() { ots-cert "$@"; }
```

## 1. Skapa nyckeln och lämna ut den publika delen

Skapa en ny privat katalog utanför säkerhetskopiering och synkning. Plånboken (`wallet.sqlite`) ska stanna hos signeraren.

```sh
umask 077
d=$(mktemp -d "${TMPDIR:-/tmp}/ots.XXXXXXXX")
mkdir "$d/mottagare"
ots keygen --wallet "$d/wallet.sqlite" --public-key "$d/publik.key"
```

**Innan du väljer vilka byte som ska signeras:** ge mottagaren `publik.key` (32 råa byte) via en oberoende kanal där mottagaren kan kontrollera avsändaren, till exempel ett USB-minne som överlämnas personligen. Mottagaren sparar nyckeln och godtar inte en ersättningsnyckel som följer med filen eller signaturen. I det lokala exemplet motsvarar denna kopiering överlämningen:

```sh
cp "$d/publik.key" "$d/mottagare/betrodd.key"
```

## 2. Välj filen, signera och verifiera

Nu väljer signeraren filen. Här skapar `printf` en binär exempelfil med bland annat en nollbyte och radslutet CRLF. Signeringen använder filens byte oförändrade: ingen textavkodning, ändring av radslut eller förhashning av filen behövs. Även en tom fil går bra; gränsen är 1 MiB (1 048 576 byte).

```sh
printf '\377\000OTS\r\n' > "$d/fil.bin"
ots sign --wallet "$d/wallet.sqlite" --message "$d/fil.bin" --signature "$d/fil.sig"
```

Skicka bara filen och den fristående signaturen (1 696 råa byte). Mottagaren verifierar med sin **tidigare sparade** nyckel:

```sh
cp "$d/fil.bin" "$d/fil.sig" "$d/mottagare/"
ots verify --public-key "$d/mottagare/betrodd.key" \
  --message "$d/mottagare/fil.bin" --signature "$d/mottagare/fil.sig"
```

Avslutningskod `0` betyder lyckat kommando (`valid` vid verifiering); `1` betyder ogiltig signatur (`invalid`); `2` betyder användnings- eller driftfel, t.ex. att filen inte går att läsa. CLI:t skriver inte över befintliga utdatafiler.

## Om signeringen avbryts

Plånboken markerar nyckeln som förbrukad på disk **innan** signaturen beräknas eller lämnas ut. Efter en krasch eller ett skrivfel kan alltså nyckeln vara förbrukad trots att signaturfilen saknas. Finns filen, verifiera den först; verifiering går att upprepa. Ett känt fel före förbrukningen (t.ex. att utdatafilen redan finns) kan du rätta och försöka igen med samma originalplånbok och ett ledigt filnamn.

Om nyckeln är förbrukad och ingen giltig signatur finns, börja om från steg 1 med en ny nyckel. Kopiera, klona eller återställ aldrig en aktiv plånbok från en säkerhetskopia eller ögonblicksbild: den äldre kopian kan signera en andra gång med samma engångsnyckel och därmed undergräva signaturernas säkerhet. Den publika nyckeln kan däremot exporteras igen från originalplånboken, även efter förbrukning:

```sh
ots public-key --wallet "$d/wallet.sqlite" --out "$d/publik-igen.key"
```

Se [produktkontraktet](product-contract.md) för det binära formatet och gränserna för den experimentella signaturen.
