# Säkerhetsgränser för OTS Cert Community

**Vad betyder en giltig signatur?** Verifieraren ska få den publika engångsnyckeln via en betrodd kanal *innan artefakten väljs för signering*. Då avgör inte avsändaren av artefakten vilken nyckel verifieraren litar på. Verifieringen kontrollerar att den fristående signaturen stämmer för exakt den mottagna byteföljden och den förvalda nyckeln. Den bevisar inte vem som äger nyckeln, när signeringen skedde eller att nyckeln faktiskt var betrodd då. Det finns ingen återkallning: att sluta lita på en nyckel är mottagarens eget beslut.

**Engångsnyckeln.** Varje nyckel får signera en gång. Plånboken (`wallet.sqlite`) markerar nyckeln som förbrukad på disk innan signaturen beräknas eller lämnas ut, så en krasch eller ett skrivfel kan förbruka nyckeln utan att en signaturfil finns. Kopiera, klona eller återställ aldrig en aktiv plånbok från en säkerhetskopia eller ögonblicksbild: den äldre kopian kan signera en andra gång med samma nyckel och därmed undergräva signaturernas säkerhet. Plånboken skyddar inte mot en angripare som redan kan läsa signerarens filsystem.

**Vad ingår inte?** Ingen certifikatparser, ingen utfärdarkedja, ingen giltighetstid och ingen tidsstämpel. Meddelanden är högst 1 MiB och hanteras som rå byte, utan textavkodning.

**Experimentell konstruktion.** `ADJUSTED` är ett forskningsformat. [Forskningsresultaten](forskning.sv.md) och [säkerhetsnoten](sakerhet.md) avgränsar argumentet till meddelandebindning under samma nyckel och salt i en klassisk idealmodell. Det är inte ett säkerhetsbevis för hela signaturen eller ett underlag för produktionsdrift. Se [produktkontraktet](product-contract.md) för format och gränser.
