---
title: Extrakcia údajov o zraniteľnostiach z textových popisov pomocou lokálneho jazykového modelu
author: Pavlo Orsahosh
---

# Správa zo semestrálneho projektu


## Opis riešeného problému
V oblasti kybernetickej bezpečnosti existuje obrovské množstvo opisov softvérových zraniteľností. Hoci podstatná časť kritických informácií o týchto zraniteľnostiach je uvedená v podobe bežného textu – ktorý je pre ľudí ľahko zrozumiteľný – pre softvérové ​​systémy predstavuje automatické spracovanie týchto údajov značnú výzvu.

Hlavný problém spočíva v tom, že extrakcia a štruktúrovanie informácií z textových opisov nie sú vždy jednoduché, keďže rovnaké charakteristiky zraniteľnosti môžu byť opísané pomocou odlišnej terminológie.
Na účely hodnotenia zraniteľností je nevyhnutné nielen vedieť, že zraniteľnosť existuje, ale aj pochopiť, ako ju môže útočník zneužiť a aké môžu byť potenciálne následky. Textový opis môže napríklad odhaliť, že útok nevyžaduje autentifikáciu, možno ho vykonať na diaľku a môže viesť k spusteniu ľubovoľného kódu.

Vzhľadom na zložitosť automatického získavania takýchto charakteristík si analýza veľkého objemu opisov často vyžaduje značné množstvo manuálnej práce. Je to časovo náročné a prináša to riziko, že dôležité podrobnosti môžu byť prehliadnuté. Automatizácia by mohla tento proces zefektívniť, urýchliť štruktúrovanie údajov a sprístupniť informácie na ďalšiu analýzu.

V tejto súvislosti vyvstáva otázka: možno na automatickú analýzu opisov zraniteľností využiť lokálny jazykový model a do akej miery dokáže presne extrahovať potrebné informácie a prezentovať ich v štruktúrovanom formáte, napríklad JSON?

## Kontext a aktuálny stav
Aká je aktuálna situácia a stav riešenia? Ako podobné problémy riešia iní?



## Návrh riešenia
Na realizáciu praktickej časti tejto práce plánujem použiť lokálny model veľkého jazykového modelu (LLM) a programovací jazyk Python. Python je programovací jazyk, ktorý disponuje rozsiahlou knižnicou a nástrojmi na spracovanie údajov, interakciu prostredníctvom API a integráciu jazykových modelov. Plánujem použiť nástroj Ollama na spúšťanie a správu jazykových modelov lokálne.

Základný postup riešenia:
1. Zber údajov: Budem získavať záznamy o zraniteľnostiach softvéru vo formáte JSON prostredníctvom rozhrania NVD API.
2. Výber údajov: Z získaných záznamov vyberiem relevantné informácie, konkrétne textové popisy zraniteľností.
3. Extrakcia informácií: Vybrané textové popisy spracujem pomocou lokálneho jazykového modelu, ktorý z nich extrahuje potrebné znaky a premení ich na štruktúrovaný formát JSON.
4. Ukladanie výsledkov: Získané štruktúrované údaje uložím do súborov vo formáte JSON na ďalšie spracovanie.
5. Hodnotenie: Porovnám získané výsledky s referenčnými údajmi a vyhodnotím presnosť extrakcie informácií.

Na overenie navrhovaného riešenia používam jazykový model Qwen3 (s budúcim rozšírením a využitím ďalších modelov).

## Merateľné ciele projektu

1. **Prototyp a REST API**
   - Vytvoriť funkčný prototyp, ktorý spracuje aspoň 10 rôznych CVE.
   - Implementovať endpointy na spracovanie jedného popisu aj dávky popisov.

2. **Spracovanie chýb a logovanie**
   - Implementovať centrálne spracovanie chýb a logovanie.
   - Pri nevalidnej odpovedi modelu vykonať najviac 3 opakované pokusy.
   - Zabezpečiť kontrolované spracovanie nedostupnosti modelu.

3. **Metriky a porovnanie modelov**
   - Porovnať aspoň 2 jazykové modely.
   - Zmerať presnosť extrakcie, priemerný čas spracovania,
     odozvu API a počet spracovaných popisov za minútu.

4. **Backend a databáza**
   - Ukladať výsledky, použitý model, prompt a čas spracovania.
   - Implementovať endpointy na prístup k histórii.
   - Umožniť zmenu jazykového modelu.

5. **Hromadné spracovanie**
   - Implementovať asynchrónne spracovanie pomocou fronty.
   - Spracovať dávku 1000 popisov bez straty úloh
     a nekontrolovaných chýb.

6. **Testovanie**
   - Vytvoriť testy hlavných služieb a API.
   - Dosiahnuť pokrytie kódu testami aspoň 70 %
     v týchto častiach.

7. **Docker**
   - Zabezpečiť spustenie celej služby jedným príkazom.

8. **Dokumentácia**
   - Vytvoriť OpenAPI dokumentáciu s príkladmi.
   - Vytvoriť README s postupom inštalácie a spustenia.

9. **Bezpečnosť a optimalizácia**
   - Implementovať autentifikáciu pomocou API kľúča,
     rate limiting a validáciu vstupov.
   - Realizovať aspoň jedno merateľné zlepšenie výkonu.

10. **Frontend**
    - Vytvoriť jednoduché webové rozhranie
      na prácu so službou.

## Alternatívy a rozhodnutia
Aké iné spôsoby riešenia som zvažoval alebo skúšal? Prečo som sa rozhodol pre zvolené riešenie?



## Detaily riešenia
Na aké zložité alebo podstatné problémy som narazil a ako som ich riešil?



## Vyhodnotenie
Ako som sa presvedčil, že som problém skutočne vyriešil?



## Závery
Čo sa podarilo a čo nie? Čo sme pritom zistili a ako bude potrebné pokračovať ďalej?



---

Doplňajte túto správu priebežne počas celej práce na projekte (ideálne každý týždeň). Píšte stručne a jasne, akoby ste vysvetľovali, čo ste urobili, svojmu kolégovi alebo spolužiakovi. Podstatné je vaše vlastné chápanie toho, čo robíte, preto píšte vlastnými slovami bez použitia LLM na generovanie textu (môžete ich však použiť na kontrolu gramatiky).
