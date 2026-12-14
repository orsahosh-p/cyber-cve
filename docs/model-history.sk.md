## 1. Východiskový stav

Prvá verzia posielala opis zraniteľnosti do Qwen3 cez Ollamu s krátkou inštrukciou a spracovala JSON, ktorý model vrátil. Spočiatku sa extrahovalo päť polí (produkt, verzia, typ zraniteľnosti, vektor útoku, oprávnenia). V prompte bolo niekoľko pravidiel, napríklad „unauthenticated znamená NONE“.

**Prvé pozorovanie, 25. 11., 12 známych CVE na `qwen3:4b-instruct` *(poznámky)*.** Všetkých 12 odpovedí bolo platných JSON, ale časť obsahu bola nesprávna:

- Sudo „Baron Samedit“ (CVE-2021-3156): vektor útoku NETWORK a oprávnenia NONE, hoci ide o lokálnu eskaláciu.
- Spring4Shell: do poľa verzia sa dostalo „JDK 9+“.
- Log4j: verzia `2-15.0` namiesto `2.15.0`.
- BlueKeep a Zerologon: verzia „unknown“ a „Not specified“.

Poučenie, ktoré určilo všetko ďalšie: **platný formát neznamená správny obsah a model háda, keď v texte chýbajú informácie.** API a frontend vytvorené v ten istý deň riešili prístup k modelu, nie samotný model.

**Prvé meranie východiskového stavu (`0_baseline`)**: približne polovica polí správne, ~51 % po 66 CVE (beh sa tam zastavil). Typické problémy: neexistujúce ID CWE alebo CWE, ktoré pomenúva následok namiesto príčiny, názvy výrobcov a produktov zapísané inak než v CPE názvoch NVD a príliš vysoko odhadnuté dopady.

## 2. Výber modelu

Na rovnakých 10 CVE dosiahol `qwen3:1.7b` 64 % za 7,3 s a `qwen3:4b-instruct` 68 % za 18,8 s. Neskôr s kompletným pipeline dosiahli oba modely presne 72 % na 100 CVE (`final_G`, `final_G_4b`; model 4B bol lepší na 7 CVE a horší na 7), pričom trval 18,2 s oproti 7,8 s. **Väčší model prestal pomáhať, keď prompt niesol dobrý kontext**, pretože metriky CVSS z veľkej časti určuje hlasovanie, takže veľkosť modelu takmer nehrá rolu. Služba si ponechala model 1.7B: je 2 až 3-krát rýchlejší a zmestí sa na Mac s 8 GB pamäte.

Poznámky nezaznamenávajú, prečo sa model 4B prestal používať ako predvolený, okrem argumentu rýchlosti a pamäte.

## 3. Doladenie (fine-tuning): vyskúšané a zavrhnuté *(poznámky, 12. 12.)*

Na MacBooku s 8 GB sa skúšalo trénovanie LoRA na Qwen3.5 0.8B cez MLX. Problémy prichádzali jeden za druhým:

1. Nedostatok pamäte pri dávke 4 → dávka 1 s akumuláciou gradientov.
2. Strata „explodovala“ pri rýchlosti učenia 2e-4 → 5e-5 s plynulým rozbehom.
3. Pamäte stále nebolo dosť → gradient checkpointing a príklady obmedzené na 448 tokenov.

Trénovanie bolo veľmi pomalé a spotrebovalo všetky zdroje. Netrénovaný základný model 0.8B dosiahol len ~40 % a pri CWE 0 % (`qwen3.5-0.8b__short__test`), kým `qwen3:1.7b` dosiahol ~71 %. Rozhodnutie znelo zlepšovať extrakciu **bez trénovania**: schéma, referenčný prompt, podobné príklady a následné spracovanie. Všetko od tohto bodu používa netrénovaný `qwen3:1.7b`.

## 4. Experimenty s promptom (po 30 CVE)

| Beh | Čo sa zmenilo | Skóre | Čas |
|---|---|---|---|
| A | základný prompt, voľný JSON | 55,0 % | 3,9 s |
| B | krátke pravidlá + JSON schéma | 50,0 % | 4,3 s |
| C | + 3 podobné CVE z indexu ako príklady | 75,8 % | 5,7 s |
| D | podrobný prompt v štýle analytika NVD, 3 príklady | 76,7 % | 5,9 s |
| E | podrobný prompt, 5 príkladov | 76,2 % | 7,2 s |
| F | + metriky CVSS určené hlasovaním 10 najpodobnejších CVE | 79,2 % | 7,2 s |
| G | + hlasovanie pre všetky polia | 79,2 % | 7,6 s |
| H | hlasovanie bez príkladov v prompte | 77,9 % | 4,7 s |

Čo z toho vyplynulo:

- **Podobné príklady sú najväčší jednotlivý prínos: +26 bodov** (B → C). Opis sa prevedie na vektor modelom `nomic-embed-text`, v indexe sa nájdu najbližšie CVE z rokov 2018–2022 a ich odpovede z NVD sa modelu ukážu ako vyriešené príklady.
- **Samotná JSON schéma skóre nezvýšila** (A → B), ale odstránila pokazené odpovede: každá odpoveď sa dá spracovať a každá hodnota enum je platná. Zostala.
- **Podrobný prompt** (napísaný ako pokyny NVD: príčina vs. následok pri CWE, čo znamená NETWORK/LOCAL, kedy sú oprávnenia LOW alebo HIGH, „každé XSS vyžaduje interakciu používateľa“) priniesol malý, ale stabilný prínos.
- **Hlasovanie**: metriky CVSS 10 najbližších CVE sú silný apriórny údaj. Použitie ich väčšiny pridalo 3 body (E → F), najmä pri interakcii používateľa, integrite a dostupnosti.

## 5. Kontrola na 100 CVE a čo odhalila

`final_G` (72 % na 100 testovacích CVE) ukázal dve slabé polia: **CWE 58 %** a **produkty 50 %**. Samotné hlasovanie bez modelu na 500 testovacích CVE dalo AV 86 %, PR 60 %, UI 86 %, C 77 %, I 72 %, A 79 % a CWE 58 %. To potvrdilo, že polia CVSS už z veľkej časti určujú susedia a že prácu treba sústrediť na CWE a produkty.

## 6. Kandidáti na CWE a normalizácia produktov (72 % → 82 %)

- **Kandidáti na CWE.** Hlasovaním určené CWE bolo správne na prvom mieste len v 57–63 % prípadov, ale správne CWE sa nachádzalo medzi 5 najčastejšími u susedov v 73–78 %. Preto sa týchto 5 dáva modelu a schéma povoľuje iba ich (`enum`). Model už nevymýšľa ID. Súčasťou promptu je aj referenčný zoznam CWE zostavený z trénovacej množiny (`engine/knowledge/cwe_reference.json`: 50 najčastejších CWE s typickými hodnotami CVSS).
- **Normalizácia produktov.** Predpovedané názvy výrobcov a produktov sa mapujú na 8 234 názvov, ktoré používa NVD (`engine/knowledge/products.json`), napríklad `apache` / `http_server` alebo `<name>_project` pre open-source projekty bez firmy.
- **Hlasovanie iba pri zhode susedov.** Metrika sa z hlasovania preberie, len ak sa zhodujú aspoň 7 z 10 susedov (`VOTE_MIN = 0.7`); inak platí odpoveď modelu.

Výsledok na 100 CVE z roku 2023 (`valid_cand5_model`): **81,9 %**, produkty 88 %, CWE 66 %. V poznámkach tá istá zmena vyšla ako 82,1 % oproti 79,1 % pre 7 polí bez produktov, CWE 66 % oproti 61 %. Pridanie názvov a krátkych opisov CWE do zoznamu kandidátov dalo 87–88 % na vzorke 30 CVE (`v2_details`, `v2_names`).

Na iba 10 testovacích CVE dosiahla nová schéma 67,5 % oproti 71,2 % pri starej (`final_H2_10`). Ide o rozdiel 3 polí z 80, teda šum, a preto sa schéma ponechala ako hlavná.

## 7. Poctivé počítanie produktov

Časť chýb pri produktoch bola chybou kontroly, nie modelu: `linux-kernel` a `linux_kernel` sa počítali ako rôzne. Pravidlo sa stalo: veľkosť písmen a oddeľovače nezáleží, jeden názov môže byť súčasťou iného (`linux` ≈ `linux_kernel`) a stačí, aby sa zhodoval jeden produkt. Na tých istých 100 testovacích CVE vzrástli produkty z 50 % na 86 % a celkové skóre zo 71,8 % na 76,2 %. **Je to zmena merania, nie modelu**, preto treba prírastok pri produktoch z 50 % na 88 % čítať s týmto vedomím.

## 8. Nápady, ktoré sa vyskúšali a vrátili späť *(poznámky)*

Ďalšie štyri nápady sa overili a potom odstránili, pretože sa rozhodlo ponechať model tak, ako je, a sústrediť sa na službu okolo neho:

| Nápad | Výsledok |
|---|---|
| Preusporiadanie susedov podľa spoločných vzácnych slov | +0,9 na valid, +0,8 na test |
| AC a scope len hlasovaním | 95 % a 91 % na teste (neskôr sa AC a scope pridali poriadne, časť 9) |
| Pravidlo pre verzie z fráz ako „before X“ | 60 → 62 z 97 |
| Opisy CWE z MITRE pre kandidátov | bez zmeny (70 % = 70 %) |

Zostalo všetko okolo modelu, čo nemení jeho odpovede na skutočné opisy:

- filter „toto nie je opis zraniteľnosti“: skutočné opisy majú podobnosť s indexom aspoň 0,706, nesúvisiace frázy najviac 0,657, preto je prah 0,68;
- hodnota istoty a značky „skontrolovať“ pri poliach, kde sa susedia nezhodujú;
- opravy od používateľov, ktoré sa po schválení administrátorom stanú novými príkladmi;
- synchronizácia indexu príkladov s NVD, takže systém sa učí nové CVE bez trénovania.

## 9. Desať polí: zložitosť útoku a rozsah

Aby sa dalo vypočítať skutočné skóre CVSS v3.1, pridali sa zložitosť útoku (AC) a rozsah (S). Všetkých 68 791 príkladov v indexe sa doplnilo týmito dvoma metrikami zo súborov NVD (`scripts/backfill_metrics.py`), prompt dostal pre ne pravidlá (HIGH zložitosť iba pri race condition, pozícii man-in-the-middle alebo nepredvolenom nastavení; CHANGED rozsah pri XSS v prehliadači obete a pri úniku z VM, kontajnera alebo sandboxu) a obe sa určujú hlasovaním ako ostatné metriky.

Na 100 testovacích CVE (`ac_scope_test`): **81,7 % z 10 polí**, zložitosť útoku 96 %, rozsah 94 %, 46 CVE s 9–10 správnymi poľami, 8,7 s na CVE. Nové polia patria medzi najpresnejšie, takže celkové skóre sa udržalo, kým výstup sa stal úplným vektorom CVSS.

## 10. Beh na 1000 CVE

Aby sa overilo, že 82 % nie je náhoda na 100 CVE, celý pipeline prebehol cez noc na **1000 nevidených CVE publikovaných v rokoch 2024–2025** (`night_1000`, `data/dataset_1000/`, žiadne z nich nie je v indexe príkladov).

| | |
|---|---|
| Skóre | **81,7 %** z 10 polí (rovnako ako na 100 CVE) |
| CVE s 9–10 správnymi poľami | 521 (52 %) |
| Čas | 9,0 s na CVE na MacBooku Neo (Ollama s Metal); spolu asi 2,5 hodiny |
| Zlyhania | 1 (zamietnuté ako nie opis zraniteľnosti) |

| Pole | Presnosť |
|---|---|
| Rozsah (scope) | 95,2 % |
| Zložitosť útoku | 95,1 % |
| Vektor útoku | 90,5 % |
| Produkty | 89,3 % |
| Interakcia používateľa | 89,1 % |
| Dostupnosť | 79,8 % |
| Dôvernosť | 75,6 % |
| Integrita | 74,6 % |
| Požadované oprávnenia | 66,6 % |
| CWE | 61,3 % |

Úvodná stránka zobrazuje tento beh (časť 02, z `frontend/accuracy.json`). Vektor útoku na úrovni 90 % je pole, do ktorého patrila chyba Sudo z prvého pozorovania; či ju opravili príklady od susedov alebo hlasovanie, sa zo záznamov nedá dokázať.

## 11. Ten istý model v aplikácii pre Mac

Aplikácia pre Mac (`desktop/`) spúšťa rovnaký pipeline cez llama.cpp namiesto Ollamy, z tých istých váh GGUF. Embeddingy sa zhodujú s Ollamou (kosínusová podobnosť 0,99999), prompt sa zostavuje presne tak, ako ho pre qwen3 zostavuje Ollama, a pri kontrolnej vzorke boli odpovede rovnaké (10 z 10 polí pri každom z 3 CVE). Tri CVE sú rýchly test funkčnosti, nie meranie.

## Dnešný pipeline

```
opis
  → embedding (nomic-embed-text) → 20 najbližších CVE z 2018–2022 (68 791 v indexe)
  → zamietnuť, ak je najbližšie pod podobnosťou 0,68
  → prompt: podrobné pravidlá analytika NVD + referencia CWE
            + 5 najbližších CVE s odpoveďami NVD ako príklady
            + 5 kandidátov na CWE (s názvami) od susedov
  → qwen3:1.7b, teplota 0, JSON schéma (CWE obmedzené na kandidátov)
  → produkty namapované na názvy NVD
  → každá metrika CVSS: väčšina z 10 najbližších, ak sa zhoduje ≥ 7, inak model
  → skóre a vektor CVSS v3.1, istota a značky „skontrolovať“ tam, kde sa susedia nezhodujú
```

## Čo fungovalo a čo nie

| Fungovalo | Nefungovalo |
|---|---|
| Podobné CVE ako príklady (+26 bodov) | Väčší model (4B: rovnaké skóre, 2,3× pomalšie) |
| Obmedzenie CWE na kandidátov od susedov | Doladenie na Macu s 8 GB (nedostatok pamäte, príliš pomalé) |
| Hlasovanie o metrikách CVSS pri zhode susedov | JSON schéma ako zvýšenie skóre (opravila formát, nie presnosť) |
| Mapovanie produktov na názvy NVD | Príklady bez hlasovania alebo hlasovanie bez príkladov (každé samo je slabšie) |
| Podrobný prompt napísaný ako pokyny NVD | Preusporiadanie, pravidlá pre verzie, opisy z MITRE (bez prínosu, odstránené) |

## Kde je stále slabý

- **CWE (61 %)**: NVD často vyberá všeobecnejšie alebo konkrétnejšie CWE, než naznačuje text; mnohé chyby sú rodič/dieťa správneho CWE (napríklad CWE-119 vs CWE-787).
- **Požadované oprávnenia (67 %)**: opisy zriedka uvádzajú, či útočník potrebuje účet; „authenticated“ je často naznačené, nie napísané.
- **Dôvernosť a integrita (75 %)**: dopady sú sčasti úsudok analytika; NVD hodnotí podobné chyby rôzne.

Nápady na ďalej: počítať CWE rodič/dieťa ako čiastočnú zhodu a zobraziť obe, pridať hierarchiu CWE ku kandidátom, vážiť hlasovanie podobnosťou namiesto pevných 7 z 10 a pozrieť sa na ladiacu množinu z roku 2023 kvôli pravidlám promptu pre oprávnenia.

## Čo nie je známe

- Prečo sa predvolený model zmenil z `qwen3:4b-instruct` na `qwen3:1.7b` okrem rýchlosti a pamäte.
- Skóre medziiteračných verzií medzi ~71 % a ~82 %, ktoré sa neuložili ako pomenované behy.
- Ktorá jednotlivá zmena priniesla aký prírastok mimo tabuľky A–H, pretože viacero zmien pristálo spolu v `f74d1a0`.

## Ďalší cieľ: zlepšiť polia pod 75 %

Beh na 1000 CVE (`night_1000`) ukázal, že pod hranicou 75 % sú tri polia. Ďalšia etapa sa zameria len na ne; ostatné polia (scope, zložitosť útoku, vektor útoku, produkty, interakcia používateľa) sa nemenia.

| Pole | Teraz | Cieľ | Prečo je slabé |
|---|---|---|---|
| CWE | 61,3 % | ≥ 70 % | NVD často volí všeobecnejšie alebo konkrétnejšie CWE (rodič/dieťa, napr. CWE-119 vs CWE-787); správne CWE je medzi 5 kandidátmi len v 73–78 % prípadov |
| Požadované oprávnenia (PR) | 66,6 % | ≥ 75 % | opisy zriedka uvádzajú, či útočník potrebuje účet; „authenticated“ býva len naznačené |
| Integrita (I) | 74,6 % | ≥ 78 % | dopad je sčasti úsudok analytika; NVD hodnotí podobné chyby rôzne |

Tesne nad hranicou je dôvernosť (75,6 %); sleduje sa spolu s integritou, lebo obe majú podobnú príčinu.

**Plán, ktorý sa bude testovať:**

1. **CWE:** počítať rodiča/dieťa ako čiastočnú zhodu a zobraziť obe; pridať hierarchiu CWE ku kandidátom; rozšíriť kandidátov nad 5, ak to zvýši pokrytie.
2. **PR:** pridať do promptu pravidlá z ladiacej množiny 2023 (kedy opis znamená LOW alebo HIGH); zvážiť hlasovanie váhované podobnosťou namiesto pevných 7 z 10.
3. **I a C:** pravidlá podľa typu zraniteľnosti (napr. čítanie súboru = len dôvernosť) a váhované hlasovanie.

**Ako sa bude merať:** každá zmena sa najprv overí na ladiacej množine 2023 (valid), potom raz na teste 2024–2025. Konečné číslo sa potvrdí behom na 1000 CVE, aby rozdiel nebol šum (pri 10 CVE zmena 3 polí nič nedokazuje). Podmienka: ostatné polia nesmú klesnúť a čas na CVE zostáva okolo 9 s.

Ciele sú pracovné hodnoty, nie sľúbené výsledky.
