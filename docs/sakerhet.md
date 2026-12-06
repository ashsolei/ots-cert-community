# Vad skyddar saltet?

Frågan här är smal: kan arbete *före valet av råmeddelande* hjälpa någon att hitta ett annat meddelande med samma sammandrag? Det är inte samma fråga som om en engångssignatur går att förfalska.

## Spel för den plana R-profilen

1. Generera en färsk engångsnyckel. Motparten får bara profilen och den betrodda 32-byte­nyckeln `K`, inte ändpunkterna eller saltet.
2. Efter högst `q₀` klassiska orakelfrågor väljer motparten en exakt bytesträng `M`. Först nu beräknas dess sammandrag `D` och signaturen. Vi kan ge motparten `U`, `D` och signaturen oavsett trådformat.
3. Efter högst `q₁` ytterligare frågor lämnar motparten `M′ ≠ M`. Vinst kräver exakt `H(P ∥ 02 ∥ K ∥ U ∥ u64(len(M′)) ∥ M′) = D`, med **samma** `U` och `K`. Den avslutande kontrollen får göra en fråga som motparten inte gjorde.

Här är `H` ett idealiserat slumporakel med 256-bitars svar. Taggar och fasta fältlängder skiljer domänerna åt; i synnerhet har varje kedjeindex och steg en egen slumpfunktion. Startvärden är oberoende och likformiga. Nyckeln används en gång. `q₀` och `q₁` avser motpartens frågor, inte signerarens eller verifierarens kostnad.

### Varifrån gränsen kommer

Tänk först ut första kedjans värden `X₀,…,X₃₁=U` som oberoende likformiga strängar. I den riktiga idealmodellen läggs `Xⱼ → Xⱼ₊₁` in i stegfunktion `j`. Detta ger rätt fördelning eftersom ingen stegfunktion används två gånger på den kedjan vid nyckelgenereringen. Övriga kedjor kan genereras som vanligt. Välj även `K` likformigt och lägg in den riktiga vektoröppningen i nyckelhashens tabell med svar `K`.

Jämför nu med en simulering fram till meddelandevalet där de dolda posterna inte har lagts in och `K` visas som ett oberoende värde. Markera en tidig fråga om den:

- frågar första kedjans steg `j` på just `Xⱼ`,
- frågar efter nyckelhash på den riktiga vektorn (vars första element är `U`), eller
- frågar efter en meddelandehash med prefixet för just `K,U`.

I simuleringen är frågorna oberoende av de dolda första-kedjevärdena. Varje fråga ligger i **högst en** av domänerna, och måste i den domänen träffa ett bestämt dolt 256-bitarsfält. Sannolikheten för någon markering är högst `q₀ / 2²⁵⁶` med unionsgränsen. De två förloppen kan kopplas så att de är lika fram till första markeringen. Argumentet kräver alltså inte att verkliga SHA-256-ändpunkter *bevisligen* är likformiga givet `K`.

Utan tidig markering har inget meddelande under rätt `K,U` efterfrågats när `M` låses. Svaret `D` är då färskt. Signaturen beror på meddelandeoraklet enbart via `D`; andra meddelandeindata i domänen har fortfarande oberoende svar. Varje ny fråga för ett annat meddelande, inklusive den slutliga kontrollen, har sannolikhet `2⁻²⁵⁶` att ge just `D`. Upprepade frågor ger inget nytt försök. Sammantaget är gränsen `min(1, (q₀ + q₁ + 1) / 2²⁵⁶)`.

### Vad argumentet inte säger

Två olika återvunna `U` som båda accepteras för samma `K` skulle ge två olika ordnade ändpunktsvektorer med samma nyckelhash. Det är ett **bindningsargument**; det visar inte i sig att saltet är oförutsägbart. Med separat salt binds saltet uttryckligen före ändpunkterna i nyckelhashens indata. Det ger samma relevanta tidsordning, utan djupgissning.

Spelet är inte ett bevis för hela signaturen, flera användningar eller flera nycklar, kvantfrågor, sidokanaler eller någon särskild säkerhetsnivå hos verklig SHA-256. En förhashning av råmeddelandet *före* saltningen ändrar spelet. Nyckelspärren i Python överlever inte kopiering av processminne, `fork`, återställning av en avbild eller omstart; den är inte beständig nyckelhantering eller säker minnesradering.

Bakgrund: [Halevi och Krawczyk, Strengthening Digital Signatures via Randomized Hashing](https://doi.org/10.1007/11818175_3) och [RFC 8554, LM-OTS](https://www.rfc-editor.org/rfc/rfc8554#section-4). Experimentet är inte LM-OTS och gör inget prioritetsanspråk.
