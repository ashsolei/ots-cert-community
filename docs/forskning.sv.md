# Fjärde forskningsrundan: engångssignaturer för råa certifikatbyte

Forskningsmodulen `round4` jämför **separat salt** med ett salt som verifieraren återvinner ur den första hashkedjan. Den signerande parten tar emot de slutliga meddelandebyten direkt. Experimentet innehåller ingen certifikatparser eller certifikatkedja. Implementationen är ny utifrån rundans beskrivning, inte den ursprungliga mätkoden. [Produktutgåvorna](../README.md) använder en av dessa profiler.

## Kör från repots rot

Python 3.10+ med standardbiblioteket räcker för signering, verifiering, testvektorer och mätningar. Ingen installation behövs.

```sh
python3 -m unittest discover -v
python3 -m round4.benchmark                         # båda fulla serierna, JSON till stdout
python3 -m round4.benchmark --samples 3 --large-samples 2 --warmups 1 --flat-only
python3 tools/flat_vectors.py                       # skriv de plana testvektorerna som JSON till stdout
python3 -m examples.verify_vector                   # verifiera den sparade ADJUSTED-vektorn via produktens API
```

```python
from round4.flat import Profile, generate, verify

profil = Profile.HINT
nyckel = generate(profil)
betrodd_nyckel = nyckel.public_key  # dessa 32 byte är allt som delas i förväg
meddelande = b"\x30\x03\x02\x01\x01"  # exempel på exakta bytes, inte ett certifikat
signatur = nyckel.sign(meddelande)
assert verify(profil, betrodd_nyckel, meddelande, signatur)
```

Varje nyckel får signera **en gång**. Den förbrukas i minnet innan signaturen beräknas. Verifieraren får profil och betrodd nyckel av anroparen, inte ur signaturen. `HINT` och `SEARCH` öppnar samma nyckel: `signatur[1:]` från `HINT` är redan en `SEARCH`-signatur. Ingen andra signering behövs. Ett protokoll som kräver ett enda byteformat måste välja vilket.

## Plana profiler

| Profil | Familj | Kedjor × steg | Nivåsumma | Signatur (byte) | SHA-256-anrop vid giltig verifiering |
|---|---|---:|---:|---:|---:|
| `PLAIN` | P, inget salt | 53 × 31 | 722 | 1 696 | 724 |
| `EXPLICIT` | E, separat salt | 53 × 31 | 722 | 1 728 | 724 |
| `HINT` | R, återvunnet salt och djupbyte | 53 × 31 | 722 | 1 697 | 724 |
| `SEARCH` | R, återvunnet salt utan djupbyte | 53 × 31 | 722 | 1 696 | varierar, högst 32 djuphypoteser |
| `ADJUSTED` | E, separat salt | 52 × 35 | 708 | 1 696 | 710 |

`Pfx = ASCII("FLAT-SALT-OTS-v1") ∥ 00 ∥ familjebokstav ∥ u16(n) ∥ u16(L) ∥ u16(S)`. Heltal är osignerade i nätverksbyteordning, taggarna nedan är enstaka hexbyte och `H` är SHA-256.

- `T[i,0]` är 32 oberoende slumpbyte per kedja. `T[i,j+1] = H(Pfx ∥ 04 ∥ u32(i) ∥ u16(j) ∥ T[i,j])` för `0 ≤ j < L`. Ändpunkterna `T[i,L]` ordnas efter stigande `i`.
- `K = H(Pfx ∥ 01 ∥ B ∥ ändpunkterna)`. För E är `B` ett oberoende 32-byte­salt; annars är `B` tomt. Ändpunkterna offentliggörs inte före signering.
- `D = H(Pfx ∥ 02 ∥ K ∥ U ∥ u64(len(M)) ∥ M)`. `U` är `T[0,L]` för R, `B` för E och tomt för P. Längden anger **byte**. Ingen osaltad förhash används.
- Låt `W` vara koefficienten för `y^S` i `(1 + y + … + y^L)^n`. Läs `D` som ett 256-bitars heltal `x` i big-endian och välj nivåvektor nummer `⌊xW/2²⁵⁶⌋` i stigande lexikografisk ordning med start på noll. Båda parameteruppsättningarna har `W ≥ 2²⁵⁶`, så olika sammandrag väljer olika vektorer.
- Signaturen innehåller `T[i,L−eᵢ]` för varje nivå `eᵢ`, i kedjeordning. E lägger `B` först; `HINT` lägger `u8(e₀)` först. `SEARCH` och P skickar bara punkterna.

För R går verifieraren från första punkten till en kandidat för `U`, räknar om `D` och kräver rätt `e₀`. Djup noll innebär att punkten redan är `U`. Först när **hela** ändpunktsvektorn ger rätt `K` är verifieringen klar. `HINT` återanvänder `U` vid den kontrollen: arbetet är `722 + 1 + 1` logiska SHA-256-anrop, inte lika många interna kompressionsblock. `SEARCH` provar djup 0–31 i ordning. Varje hypotes börjar från den mottagna punkten med rätt stegtaggar; en förkastad hypotes kan kosta en genomläsning av hela råmeddelandet.

## Trädkontroller och en avvikelse

Ett balanserat binärträd har 64 kedjor med 31 steg vardera. Ett maximalt delträd vars nivåer alla är noll kan representeras av ett block. Övriga löv och delträd öppnas från vänster till höger. Båda kodningarna väljer en nivåvektor som kräver högst 56 block. Saltet i den explicita profilen lägger till ett block (högst **1 824 byte**); i ankarprofilen är första blocket alltid `T[0,30]` och behöver inte upprepas (högst **1 792 byte**).

I den här modellen räcker **inte** totalsumma 574 när `e₀=1`: de övriga 63 nivåerna skulle då summera till 573, och antalet tillåtna vektorer är mindre än `2²⁵⁶`. Vid fri summa 574 passerar antalet gränsen. Implementationen använder därför **575 kedjesteg totalt**, mot 528 för det explicita trädet: skillnaden är 47, inte rapportens 46. Rangordningen och träddomänerna var inte fullständigt specificerade i underlaget. De valda reglerna framgår av [`tree_codec.py`](../round4/tree_codec.py) och [`tree.py`](../round4/tree.py); trädformatet är inte en hävdad kompatibilitetsstandard.

En separat C++17-beräkning räknar stödmönstren från vänster till höger i stället för att kombinera delträd som Python-koden gör. Den kontrollerar alla lägre summor och även en snävare gräns på 55 block:

```sh
g++ -std=c++17 -O2 tools/tree_capacity.cpp -o /tmp/tree-capacity
/tmp/tree-capacity
```

## Vad går att reproducera?

De [fasta plana vektorerna](../tests/flat_vectors.json) innehåller hela signaturer, nycklar, salt, sammandrag och nivåer. Vektorgeneratorn importerar inte prototypen: den använder inklusion–exklusion och linjär lexikografisk sökning i stället för prototypens kumulativa tabeller. De deterministiska startvärdena är enbart testdata; `generate()` använder operativsystemets slumptalskälla.

Mätprogrammet använder 101 olika råmeddelanden om 1 024 byte per profil och en andra serie med 31 om 65 536 byte för `HINT`, `SEARCH` och `ADJUSTED`. Varje mätfall får en färsk engångsnyckel, utom att R-formaten avsiktligt delar nyckel, meddelande och punkter. Ordningen växlar. Bara verifieringen tidtas; uppvärmning, nyckelgenerering, signering och insamling av djupstatistik ligger utanför mätningen. [En full körning på denna värd](benchmark.json) innehåller medianer, observerade längder och miljöversioner. Mätvärden och antal djup varierar; testerna låser format och arbete, inte väggklocketider.

Med fasta parametrar sparar djupbytet 31 byte jämfört med ett separat salt. Med fria parametrar når den enklare `ADJUSTED` samma 1 696 byte som `SEARCH` utan upprepade meddelandehashar. [Säkerhetsnoten](sakerhet.md) avgränsar argumentet till meddelandebindning under samma nyckel och salt i en klassisk idealmodell. Det är inte ett säkerhetsbevis för hela signaturen eller ett underlag för produktionsdrift.
