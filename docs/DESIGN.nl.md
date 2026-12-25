# Ontwerp: levenscyclus en governance van AI-agents als identiteiten

[English](DESIGN.md)

> Namen, endpoints en versies in dit document volgen de huidige code. Zie ook de
> [Nederlandse handleiding](../README.nl.md) en het [dreigingsmodel](THREAT_MODEL.nl.md) met de
> tests per risico. Enkele identifiers zijn in de code half vertaald, zoals `reviewedOp` en
> `expiry_date_verlengd`; ze staan hier letterlijk zoals in de code.

Status: vastgesteld 17-10-2026 (versie 4, na vier reviewrondes). Repo: `agent-lifecycle`.
Titel README: "Wat gebeurt er als de eigenaar van een agent vertrekt?".

Dit is het tweede bewijsstuk in een reeks. Het eerste, `agent-delegation`, gaat over gedelegeerde
toegang per taak: een medewerker geeft een agent voor één dossier een kortlevend, gebonden token.
Dit bewijsstuk gaat over een andere vraag: wie is die agent eigenlijk, wie is ervoor
verantwoordelijk, hoe lang mag hij bestaan, en wat gebeurt er met hem als zijn eigenaar van
functie wisselt of vertrekt. Geen tokendelegatie dus, maar de identiteit van de agent over zijn
hele levensduur: joiner, mover, leaver, herbeoordeling en verval.

## 1. Doel en lezer

Een publiek, reproduceerbaar bewijsstuk: een AI-agent bij een (fictieve) gemeente krijgt dezelfde
levenscycluszorg als een medewerker. Hij wordt geprovisioneerd met een menselijke eigenaar, een
doel, een vervaldatum en een risicoklasse; hij bestaat alleen zolang zijn eigenaar hem bevestigt;
hij volgt zijn eigenaar bij een functiewissel; bij vertrek van zijn eigenaar wordt hij gedeactiveerd
en verliest hij zijn toegang, terwijl zijn registratie en het auditspoor bewaard blijven; en alles
wat hij doet of wat met hem gebeurt staat in één controleerbaar logboek.

Lezers: CISO's, IAM-architecten en functioneel beheerders bij Rijk, uitvoeringsorganisaties en
gemeenten die agents moeten toelaten en beheren; auditors die willen zien dat eigenaarschap en
herbeoordeling afdwingbaar zijn, niet alleen beleid op papier. In vijf minuten (README) zien dat het
werkt; in een uur (code, tests, dreigingsmodel) controleren dat het klopt.

Kernboodschap: een agent is een identiteit met een eigenaar en een houdbaarheidsdatum. De
toegang van de agent is afgeleid van de relaties van zijn eigenaar en bestaat alleen zolang de
levenscyclus dat toestaat. Vertrekt de eigenaar, wisselt die van team of blijft de bevestiging
uit, dan houdt de toegang op zonder dat iemand per agent iets hoeft uit te zetten.

## 2. Scenario (fictief, publiek domein)

Gemeente Lindevoort (fictief), twee teams:

| Team (SCIM-groep) | Medewerkers | Dossiers |
|---|---|---|
| `work-and-income` | Sanne de Vries (klantmanager), Bram Jansen (intake) | 2026-0142, 2026-0143 (bevat een ingevoegde instructie) |
| `care` | Kees Mulder (Wmo-consulent) | 2026-0301, 2026-0302 |

Agents:

| Agent (SCIM-user, `userType: agent`) | Eigenaar | Doel | Risicoklasse | Tools |
|---|---|---|---|---|
| `case_assistant` | Sanne | dossiers samenvatten, conceptnotities | `middle` | `read_case`, `add_note` |
| `report_bot` | Kees | maandrapportage Wmo | `low` | `read_case` |
| `archive_bot` | Kees | eenmalige archiefcontrole, kort geldig | `low` | `read_case` |

Alle namen, dossiers en inhoud zijn verzonnen.

## 3. Wat is anders dan agent-delegation

| | agent-delegation | agent-lifecycle |
|---|---|---|
| Vraag | Mag deze agent nu, namens deze medewerker, deze taak? | Bestaat deze agent nog, van wie is hij, en wat mag hij door die relatie? |
| Bron van identiteit | Keycloak-client met sleutel | SCIM 2.0-register met een agentschema-extensie; de sleutel van de agent staat in zijn SCIM-record |
| Bron van rechten | OAuth 2.0 Token Exchange, scope per tool, mandaatregister | Relaties in OpenFGA: agent, eigenaar, team, dossier; plus de levenscyclusstatus |
| Intrekking | Mandaat intrekken, noodstop op de client | Leaver, mover, verval en uitblijvende herbeoordeling werken automatisch door |
| Menselijke rol | Medewerker geeft per sessie toestemming | Eigenaar bevestigt periodiek en bij elke wisseling; functioneel beheerder provisioneert en ziet het overzicht |
| Audit | Hashketen per toolactie in de API | Eén hashketen voor levenscyclusgebeurtenissen én toolcalls, met anker |

De twee passen op elkaar: in productie provisioneer je de agent zoals hier (eigenaar, verval,
herbeoordeling) en geef je hem per taak toegang zoals in agent-delegation. Deze repo bouwt het
tokendeel bewust niet opnieuw.

## 4. Architectuur

```mermaid
flowchart LR
    HR["HR / IdP<br/>SCIM-client (bron)"] -->|Users, Groups| R
    FB["Functioneel beheerder<br/>CLI"] -->|agents, controle, overzicht| R
    E["Eigenaar<br/>Sanne, Kees"] -->|bevestiging| R
    subgraph internal["netwerk internal"]
        R["registry<br/>SCIM 2.0-server, levenscyclusmotor, logboek"] --- S[("SQLite: SCIM-resources,<br/>logboek-hashketen")]
        R -->|relatietuples, preshared key| F[(OpenFGA)]
        P -->|check, preshared key| F
    end
    A["Agent<br/>LangGraph + MCP-client<br/>eigen sleutel"] -->|tools/call + agent-assertie| P["gateway<br/>MCP-gateway + dossier-API"]
    P -->|GET /scim/v2/Users/id| R
    P -->|POST /audit_log| R
    R -.->|ankerbestand| K[(apart volume)]
```

| Component | Rol | Technologie |
|---|---|---|
| `openfga` | Relatiegebaseerde autorisatie (PDP) | Officiële image `openfga/openfga:v1.23.1`, op digest gepind, in-memory datastore, authenticatie met een preshared key |
| `registry` | SCIM 2.0-server (RFC 7643/7644) voor medewerkers, teams en agents; levenscyclusmotor; herbeoordeling; beheer-API; logboek; eigenaar van de OpenFGA-store en het model | Python 3.13, FastAPI, SQLite; `openfga-sdk` voor store, model en tuples |
| `gateway` | MCP-gateway vóór de dossier-API: toetst elke toolcall aan levenscyclus en relaties | Python MCP SDK (streamable HTTP), eigen ASGI-poort, `openfga-sdk`, SQLite voor `jti`'s en notities |
| agent | LangGraph-agent met eigen sleutelpaar, roept tools aan via MCP | LangGraph, MCP-client; deterministische planner of echt model (`PLANNER=llm`) |
| `lifecycle-admin` | CLI van de functioneel beheerder: overzicht, controle, bevestiging, logboek, demoklok | Python, `rich`, tegen de beheer-API |
| demo | Regie van vijf scenario's, bewijstabel, integriteitscontrole en manipulatieproef | Python, `rich` |

Alles draait in Docker Compose met `make demo`. Geen API-sleutels, geen externe diensten.

Netwerkgrens: Compose kent twee netwerken. `internal` bevat `openfga`, `registry` en
`gateway`; `front` bevat `registry`, `gateway` en de demo-container (waarin de agent draait). De
agent kan OpenFGA dus niet bereiken, en OpenFGA eist bovendien een preshared key
(`OPENFGA_AUTHN_METHOD=preshared`) die alleen `registry` en `gateway` krijgen; bij de
integratietests krijgt ook de testcontainer (`tests`) beide netwerken en de sleutel. "Geen
OpenFGA-toegang voor de agent" is daarmee een netwerk- en authenticatiefeit, niet het ontbreken van
een SDK-aanroep.

### 4.1 Register: SCIM 2.0 met een agentschema-extensie

Het register is een SCIM 2.0-serviceprovider. HR of de IdP (de SCIM-client "bron") provisioneert
medewerkers en teams precies zoals ze dat vandaag al doen bij elke SaaS-dienst. De functioneel
beheerder provisioneert agents over hetzelfde protocol, met dezelfde `User`-resource en een
extensieschema. Eén protocol, één register, één levenscyclus voor mens en agent.

#### Ondersteund SCIM-profiel

Dit is een bewust beperkt profiel. Het is niet gevalideerd tegen een echte Entra- of Okta-tenant;
de repo claimt niet meer dan wat hieronder staat.

| Onderdeel | Ondersteund | Niet ondersteund (gedocumenteerd, herkenbaar geweigerd) |
|---|---|---|
| Discovery | `GET /ServiceProviderConfig`, `/ResourceTypes` en `/ResourceTypes/{id}` (met `schemaExtensions` voor `User`), `/Schemas` en `/Schemas/{uri}` (core `User`, core `Group`, agentextensie met subattribuutmetadata); de lijsten als `ListResponse` (RFC 7644 §4); elke `meta.location` en `$ref` is een absolute URL op de basis-URL van het register (`REGISTRY_BASE`, standaard `REGISTRY_URL`) | `filter` op een discovery-endpoint: `403` (RFC 7644 §4) |
| Attribuutnamen | hoofdletterongevoelig (RFC 7643 §2.1): `Active` in een body of PATCH-`path` is `active`; het register slaat de canonieke schrijfwijze op, vóór validatie en rolscheiding. Een attribuut in twee schrijfwijzen of in twee vormen (kaal en schema-gekwalificeerd, los en in de extensiecontainer) in één object: `400 invalidValue` | |
| Attributen | strikt profiel. `User`: `userName` (verplicht, uniek, hoofdletterongevoelig), `displayName`, `userType`, `externalId`, `active` (standaard `true`, daarna altijd bepaald) en bij een agent de extensie; `groups` (readOnly, met absolute `$ref`). `Group`: `displayName` (verplicht, uniek), `externalId`, `members`. `null` is niet toegekend (RFC 7643 §2.5) | elk ander attribuut, ook uit het kernschema (`name`, `emails`): `400 invalidValue` in plaats van stil negeren |
| Resources | `POST`, `GET`, `PUT`, `PATCH`, `DELETE` op `/Users` en `/Groups`; servergegenereerde `id` en `meta` (`resourceType`, `created`, `lastModified`, `location`, `version`); `schemas` met core- en extensie-URI; extensieattributen in de extensiecontainer; een verwijderde medewerker verdwijnt ook uit elke groep | `/Me` (elke methode), `POST /Bulk` en `POST .../.search`: `501` als SCIM-fout (RFC 7644 §3.11 en §3.12); enterprise-extensie, geneste groepen (een `member` moet een `User` zijn) |
| Filter | `attr eq "waarde"` (de waarde als JSON-string) op `userName`, `displayName`, `userType`, `externalId`, `id`; combinaties met `and`; `id` en `externalId` exact, de rest hoofdletterongevoelig | `ne`, `co`, `sw`, `pr`, `or`, `not`, groepering, filters op extensieattributen: `400 invalidFilter` |
| Projectie (RFC 7644 §3.9) | `attributes` of `excludedAttributes` op lijsten, `GET` per resource en de antwoorden van `POST`, `PUT` en `PATCH`; hele attributen, met of zonder kernschema-prefix, en de agentextensie als geheel; `id` en `schemas` komen altijd terug; `ETag` en `Location` blijven staan | beide parameters tegelijk, een subattribuut (`members.value`) of een attribuut uit een ander schema: `400 invalidValue`, vóór er iets wijzigt |
| PATCH (RFC 7644 §3.5.2) | `add`, `remove`, `replace`, operatienaam hoofdletterongevoelig; `path` als `attr`, `kern-urn:attr`, `ext-urn:attr`, `members`, `members[value eq "id"]` (alleen `remove`); `add`/`replace` zonder `path` met een waardeobject, met kale of schema-gekwalificeerde sleutels (`urn:ietf:params:scim:schemas:core:2.0:User:active`, `ext-urn:attr`) of de extensiecontainer, met hetzelfde gevolg als het overeenkomende `path`; `remove` van een niet-lid slaagt; een readOnly-attribuut mag alleen ongewijzigd terugkomen; alle operaties atomair: faalt één, dan verandert niets | `remove` zonder `path`: `400 noTarget`; een waarde zonder `path` die geen object is: `400 invalidValue`; `remove` of `null` op een verplicht attribuut en elke wijziging van een readOnly-attribuut: `400 mutability`; andere filterexpressies en subattribuutpaden in `path`: `400 invalidPath` |
| PUT | Vervangt de resource; `readOnly`- en serverattributen uit de body worden genegeerd (RFC 7644 §3.3), `id` en `meta` blijven | |
| ListResponse | `totalResults`, `itemsPerPage`, `startIndex`, `Resources`; `startIndex` kleiner dan 1 telt als 1, een negatieve `count` als 0, hoogstens 200 per pagina (`filter.maxResults`) | `sortBy`, `sortOrder`: `400 invalidValue` (`sort.supported` is `false`) |
| Fouten | `urn:ietf:params:scim:api:messages:2.0:Error` met `status`, `detail` en bij `400` een `scimType` (`invalidSyntax`, `invalidFilter`, `invalidValue`, `mutability`, `noTarget`, `invalidPath`); `409 uniqueness` bij een bezette naam; ook `401`, `403`, `404`, `405`, `412`, `413` en `501` onder `/scim/v2` als SCIM-fout | |
| Concurrency (RFC 7644 §3.14) | `meta.version` als zwakke ETag (`W/"3"`) in de resource en in `ETag`; `If-Match` bij `PUT`, `PATCH` en `DELETE` op `/Users` en `/Groups`, met `*` of een lijst, zwak vergeleken (zie de toelichting hieronder); een andere versie, of een waarde die geen `*` en geen lijst van entity-tags is (`W/1`, `garbage*`): `412`, er verandert niets; zonder `If-Match` geldt last-write-wins | `If-None-Match`: een `GET` geeft altijd `200` met de hele resource, omdat de effectieve status en `groups` afgeleid zijn en kunnen veranderen zonder dat `meta.version` verandert |
| Media | `application/scim+json` (ook `application/json` geaccepteerd) | |

`If-Match` vergelijkt zwak. RFC 9110 §13.1.1 schrijft voor `If-Match` sterke vergelijking voor,
waarbij een zwakke ETag nooit overeenkomt; SCIM gebruikt juist zwakke ETags met `If-Match` (RFC
7644 §3.14). Het register volgt SCIM: `W/"3"` en `"3"` matchen allebei versie 3. Een client die
`If-Match` meestuurt, krijgt zo optimistische concurrency. De demo stuurt geen `If-Match` mee en
werkt dus last-write-wins. De header zelf moet wel de syntax van RFC 9110 §13.1.1 volgen: `*` of
een kommalijst van entity-tags tussen aanhalingstekens, waarbij lege lijstelementen niet meetellen
(§5.6.1). Een ongeldige waarde geeft `412` en wordt niet genegeerd: negeren zou van een client die
om een voorwaarde vraagt stil een last-write-wins-schrijver maken.

#### Agentextensie

Een agent is een `User` met `userType: "agent"` en de extensie
`urn:oomny:scim:schemas:extension:agent:1.0` (een private URN; RFC 7643 §3.3 vraagt alleen een
URI, in productie neem je een eigen namespace). Attributen:

| Attribuut | Type | Mutability | Betekenis |
|---|---|---|---|
| `owner` | complex `{value, $ref, display}` | readWrite, verplicht | `value` is de SCIM-id van de menselijke eigenaar; `$ref` en `display` zijn afgeleid en worden door de server gezet. De eigenaar moet bestaan, `active` zijn en geen agent zijn |
| `purpose` | string | readWrite, verplicht | Waarvoor de agent bestaat; de eigenaar bevestigt dit doel |
| `expiry_date` | dateTime | readWrite, verplicht | Harde einddatum, moet bij aanmaak in de toekomst liggen; daarna is de agent `expired` en kan alleen de beheerder een nieuwe datum zetten |
| `risk_class` | string, canoniek `low`, `middle`, `high` | readWrite, verplicht | Bepaalt in productie termijnen en goedkeuringseisen; in de demo informatief en in het overzicht |
| `permittedTools` | multi-valued string | readWrite | Tools die de agent mag aanroepen; het register schrijft ze als relaties naar OpenFGA |
| `publicKey` | string (JWK als JSON) | readWrite, verplicht | Publieke sleutel (P-256, `alg` ES256) waarmee de agent zich bij de poort identificeert. Het register bouwt de sleutel bij provisioning op en weigert een onbruikbare JWK met `400 invalidValue` (zie §4.4, Handtekening) |
| `reviewPeriod` | string, duur | readWrite | Hoe lang een bevestiging geldig is (standaard `P90D`) |
| `confirmation_window` | string, duur | readWrite | Hoe lang de eigenaar na "herbeoordeling vereist" heeft om te bevestigen (standaard `P14D`) |
| `lifecycleStatus` | string | readOnly | `review_required`, `active`, `deactivated`, `expired`; effectieve status op het moment van lezen (zie 4.2) |
| `status_reason` | string | readOnly | Waarom de status is wat hij is (zie 4.2) |
| `statusSince` | dateTime | readOnly | Moment waarop de status is ingegaan (bij tijdregels: het moment waarop de termijn verstreek, niet het moment van de controlerun) |
| `lastConfirmation` | dateTime | readOnly | Laatste bevestiging door de eigenaar |
| `confirmedVersion` | string | readOnly | `meta.version` van het record op het moment van de laatste bevestiging |
| `nextReview` | dateTime | readOnly | `lastConfirmation` + `reviewPeriod` |
| `confirmation_deadline` | dateTime | readOnly | Alleen bij `review_required`: `statusSince` + `confirmation_window` |
| `reviewedOp` | dateTime | readOnly | Registertijd waarop de effectieve status is bepaald (de demoklok, zie 4.8) |

Duren zijn een beperkte ISO 8601-vorm: alleen weken, dagen, uren, minuten en seconden (`P90D`,
`P2W`, `PT36H`). Jaren en maanden worden geweigerd (`400 invalidValue`), net als nul of negatief.

Het kernattribuut `active` van een agent is de administratieve inschakeling door de beheerder, niet
de effectieve toegang: `true` bij `active` en `review_required`, `false` bij `deactivated`
en `expired`. Een `PATCH active=false` door de beheerder is de noodstop
(`disabled_by_administrator`), ook al bij aanmaak: een agent die met `active=false` wordt
aangemaakt, is meteen `deactivated` en de eigenaar kan hem niet bevestigen. `active=true`
heractiveert niet rechtstreeks maar zet `review_required`: de eigenaar moet opnieuw ja
zeggen. Effectieve toegang vereist altijd `lifecycleStatus == active`.

#### Rolscheiding

De bron (HR/IdP) mag alleen medewerkers (`userType != agent`) en groepen beheren; de beheerder
alleen agents. De controle gebeurt op de opgeslagen resource én op het resultaat van `POST`, `PUT`
of `PATCH`: de bron kan een medewerker dus niet via `userType` in een agent veranderen, en de
beheerder kan een agent niet in een medewerker veranderen (`400 mutability`, gelogd). `userType`
van een bestaand record is onveranderlijk tussen de klassen mens en agent. De agent zelf heeft geen
enkel SCIM- of beheerrecht: zijn assertie geldt alleen bij de poort.

Authenticatie op het register: Bearer-tokens per principal (`source`, `administrator`, `gateway` en
per eigenaar), bij de eerste start lokaal gegenereerd in een Docker-volume, nooit in git. Een
eigenaarstoken is gebonden aan de onveranderlijke SCIM-`id` van de eigenaar, niet aan `userName`: na
verwijderen en opnieuw aanmaken van dezelfde `userName` is het oude token niets waard. In productie
komen de bron- en beheertokens uit de IdP of een secret store en logt de eigenaar in met OIDC; dat
deel is hier bewust vervangen door lokale tokens, zodat de repo zonder identity provider draait en
het verhaal bij de levenscyclus blijft.

### 4.2 Levenscyclusmotor

De motor draait in het register. Toestanden en overgangen van een agent:

```mermaid
stateDiagram-v2
    [*] --> review_required: aangemaakt door beheerder
    review_required --> active: eigenaar bevestigt
    active --> review_required: eigenaar wisselt van team (mover)
    active --> review_required: reviewPeriod verstreken
    active --> review_required: nieuwe eigenaar of configuratie gewijzigd
    review_required --> deactivated: confirmation_window verstreken
    active --> deactivated: eigenaar vertrekt of wordt verwijderd (leaver)
    review_required --> deactivated: eigenaar vertrekt (leaver)
    active --> deactivated: beheerder zet active=false (noodstop)
    review_required --> deactivated: beheerder zet active=false (noodstop)
    deactivated --> review_required: beheerder zet active=true (eigenaar actief)
    active --> expired: vervaldatum bereikt
    review_required --> expired: vervaldatum bereikt
    deactivated --> expired: vervaldatum bereikt (niet bij noodstop)
    expired --> review_required: beheerder zet nieuwe vervaldatum
```

#### Effectieve status en tijdregels

Tijdregels gelden op elk moment van lezen, niet pas bij een controlerun. Het register bepaalt bij
elke `GET` van een agent (dus ook bij elke toolcall via de poort) de **effectieve status** uit de
opgeslagen status en de registertijd `now`:

1. Opgeslagen `deactivated` met reden `disabled_by_administrator` (noodstop): blijft zo. De
   noodstop is dominant; geen enkele andere gebeurtenis (mover, eigenaarswissel, nieuwe
   vervaldatum, verval) verandert hem. Alleen `PATCH active=true` door de beheerder heft hem op,
   waarna de overige regels direct opnieuw gelden.
2. `expiry_date ≤ now`: `expired` (`expiry_date_reaches`), `statusSince = expiry_date`.
3. Opgeslagen `active` en `nextReview ≤ now`: `review_required`
   (`periodic_review`), `statusSince = nextReview`,
   `confirmation_deadline = nextReview + confirmation_window`.
4. `review_required` (opgeslagen of uit regel 3) en `confirmation_deadline ≤ now`:
   `deactivated` (`not_reviewed`), `statusSince = confirmation_deadline`.
5. Anders de opgeslagen status.

`POST /admin/check` maakt de effectieve status persistent, verwijdert toegangsrelaties en logt
elke overgang. Een vertraagde controlerun verschuift dus geen deadline en levert geen extra toegang:
de poort ziet dezelfde effectieve status als de controle later vastlegt. Elke persistent gemaakte
overgang verhoogt `meta.version`, zodat een lopende toolcall op de oude versie strandt (4.4).

#### Gebeurtenissen

| Gebeurtenis | Bron | Gevolg voor de agents van de eigenaar |
|---|---|---|
| Joiner: agent aangemaakt | beheerder, `POST /Users` | `review_required` (`awaiting_owner`), `confirmation_deadline = now + confirmation_window`; geen toegang tot de eigenaar bevestigt. Met `active=false` in de `POST`: `deactivated` (`disabled_by_administrator`), zie Noodstop. Geweigerd (`400`) als de vervaldatum niet in de toekomst ligt, een termijn ongeldig is, of de eigenaar ontbreekt, inactief is of een agent is |
| Bevestiging | eigenaar, `POST /admin/agents/{id}/confirmation` | `active`, `lastConfirmation = now`, `confirmedVersion = meta.version`; toegangsrelaties gesynchroniseerd (zie 4.3) |
| Mover: teamlidmaatschap van de eigenaar wijzigt feitelijk | bron, `PATCH`/`PUT`/`DELETE` op `/Groups` | teamrelaties in OpenFGA bijgewerkt (toegang tot oude teamdossiers verdwijnt direct); elke agent van een eigenaar wiens lidmaatschap feitelijk is veranderd: `review_required` (`owner_changed_team`). Een agent die al op bevestiging wachtte, houdt zijn deadline maar krijgt een nieuwe `meta.version`, zodat een vóór de wissel gelezen versie niet meer bevestigt. Een herhaalde identieke `PATCH` of een `PUT` met dezelfde leden verandert niets en dwingt geen beoordeling af |
| Leaver: eigenaar `active=false` of verwijderd | bron | agent `deactivated` (`owner_departed`), `active=false`, toegangsrelaties verwijderd. Bij verwijderen haalt het register de medewerker ook uit elke groep (per groep gelogd als `member_removed`), zodat geen groep naar een niet-bestaande `User` verwijst |
| Eigenaar gewijzigd | beheerder, `PATCH` op `owner` | nieuwe eigenaar moet bestaan, actief zijn en een mens zijn (`400`); `agent#owner` naar de nieuwe eigenaar; `review_required` (`new_owner`). Dit is ook de herstelroute na een leaver |
| Configuratie gewijzigd | beheerder, `PATCH`/`PUT` op `purpose`, `permittedTools`, `publicKey`, `expiry_date`, `reviewPeriod` of `confirmation_window` | als de agent `active` was: `review_required` (`configuration_changed`), toegangsrelaties verwijderd; de eigenaar bevestigt de nieuwe configuratie. Een nieuwe `expiry_date` op een `expired` agent: `review_required` (`expiry_date_verlengd`) |
| Periodieke herbeoordeling | tijdregel 3 | `review_required` (`periodic_review`) |
| Niet bevestigd | tijdregel 4 | `deactivated` (`not_reviewed`) |
| Verval | tijdregel 2 | `expired` (`expiry_date_reaches`), `active=false`, toegangsrelaties verwijderd bij de controle; de poort en de OpenFGA-conditie weigeren al eerder |
| Noodstop | beheerder, `PATCH active=false` | `deactivated` (`disabled_by_administrator`), dominant; ook op een al gedeactiveerde agent en na een leaver |
| Heractivering | beheerder, `PATCH active=true` | als de agent effectief niet is ingeschakeld: `review_required` (`heractiveerd_by_administrator`), mits de eigenaar bestaat en actief is (anders `409`). Is de agent al ingeschakeld, dan verandert er niets |
| Verwijderd | beheerder, `DELETE /Users/{id}` | alle tuples van de agent verwijderd (ook `agent#owner`), gelogd `removed` |

Noodstop en heractivering volgen alleen een expliciete opdracht: een PATCH-operatie op `active`,
of een `PUT` waarvan `active` afwijkt van de effectieve waarde. Wie een gelezen record (met de
afgeleide `active`) ongewijzigd terugschrijft of alleen een ander attribuut wijzigt, schakelt niets.

Twee soorten relaties in OpenFGA (zie 4.3): **toegangsrelaties** (`user#agent`,
`tool#allowed`) bestaan alleen zolang de agent `active` is; de **governance-relatie**
`agent#owner` bestaat zolang de agent bestaat, ook inactief. De poort toetst daarnaast de
effectieve status zelf, zodat een vertraagde of mislukte tuple-wijziging nooit toegang oplevert
(twee lagen, zie 4.4).

Een bevestiging is alleen geldig als (1) het token van een eigenaar is, (2) die eigenaar volgens het
SCIM-record de eigenaar van deze agent is, (3) de eigenaar zelf bestaat en actief is, (4) de
effectieve status `review_required` of `active` is (vernieuwen mag; `expired` en
`deactivated` niet), (5) `expiry_date > now`, en (6) de body `{purpose, version}` het huidige doel
en de huidige `meta.version` bevat (`409` bij een verouderde versie). Zo kan niemand een
inmiddels gewijzigde agent bevestigen op grond van oude gegevens. Het logboekrecord `confirmed`
legt vast wat er bevestigd is: `confirmedVersion` en `configuration` (doel, vervaldatum, tools,
publieke sleutel en beide termijnen, met de standaardtermijn ingevuld als de agent er geen heeft).
Een latere wijziging van de resource verandert dat record niet.

### 4.3 Autorisatiemodel in OpenFGA

`openfga/model.fga` (OpenFGA DSL, schema 1.1), getest met `fga model test` op
`openfga/model.fga.yaml`; het register schrijft het model als `openfga/model.json` naar de store
(zie het consistentiecontract hieronder):

```
model
  schema 1.1

type user
  relations
    define agent: [agent with not_expired]

type agent
  relations
    define owner: [user]

type team
  relations
    define member: [user]
    define agent_member: agent from member

type tool
  relations
    define allowed: [agent]

type case
  relations
    define team: [team]
    define read: member from team or agent_member from team
    define write_note: member from team or agent_member from team
    define decision_make: member from team

condition not_expired(current_timestamp: timestamp, expiry_date: timestamp) {
  current_timestamp < expiry_date
}
```

Lezing: een dossier hoort bij een team; teamleden mogen lezen en notities schrijven; een agent mag
wat zijn eigenaar mag via `agent_member: agent from member` (de agents van de teamleden). De keten
voor een toolcall is dus `agent → owner (user#agent) → team (team#member) → case (case#team)`. Een
besluit nemen kan alleen een mens; voor agents bestaat die relatie niet. Beide tuple-to-usersets
zijn geldig: `member` wijst rechtstreeks naar `user`-objecten en `team` naar `team`-objecten; de
beperking op tuple-to-userset geldt voor de relatie ná `from`, niet voor de berekende relatie
ervoor.

Twee relaties over eigenaarschap, bewust verschillend:
- `agent#owner` is het governance-feit: wie is verantwoordelijk. Dit tuple bestaat zolang de
  agent bestaat, ook als hij inactief is. Het is de spiegel van het SCIM-attribuut `owner`;
  het beheeroverzicht leest dat attribuut rechtstreeks uit het register (SQLite), zodat het ook
  werkt als OpenFGA even onbereikbaar is.
- `user#agent` is de werkende delegatielijn met de conditie `not_expired` (context `expiry_date` in
  het tuple, `current_timestamp` bij elke check). Dit tuple bestaat alleen zolang de agent `active`
  is. Verloopt de vervaldatum, dan weigert OpenFGA ook als de controle nog niet heeft gedraaid.
  Ontbreekt `current_timestamp` in een check, dan geeft OpenFGA een fout: fail closed.

Tuples en hun eigenaar:

| Tuple | Geschreven door | Wanneer |
|---|---|---|
| `team:<id>#member@user:<id>` | register | bij elke feitelijke mutatie van `Groups.members` (gewenste-toestandsynchronisatie per groep) |
| `agent:<id>#owner@user:<id>` | register | bij aanmaken en bij wijziging van `owner`; verwijderd bij `DELETE` |
| `user:<id>#agent@agent:<id>` (conditie `not_expired`, `expiry_date`) | register | bij overgang naar `active`; verwijderd bij elke andere status |
| `tool:<name>#allowed@agent:<id>` | register | bij overgang naar `active`, uit `permittedTools`; verwijderd bij elke andere status |
| `case:<nr>#team@team:<id>` | poort (de vakapplicatie weet van welk team een dossier is) | bij de start en bij elke relatiecheck waarbij de SCIM-id van het team is veranderd (team opnieuw aangemaakt) of het team niet meer bestaat |

Object-id's zijn de SCIM-`id`'s (onveranderlijk); `userName` staat in de auditrecords ernaast.
Teams zijn SCIM-groepen; OpenFGA kent ze onder de SCIM-id van de groep.

#### Synchronisatie en volgorde (consistentiecontract)

Alle tuplewijzigingen zijn **gewenste-toestandsynchronisaties**, geen losse add/remove-stappen: het
register leest de bestaande tuples (`Read`), berekent het verschil met de gewenste verzameling uit
de SCIM-records, schrijft deletes en writes in één `Write`, en leest terug dat het resultaat klopt.
Twee grenzen van OpenFGA dwingen soms meer dan één `Write` af: hoogstens 100 tuples per verzoek
(`maxTuplesPerWrite`), en nooit dezelfde tuple in de deletes én de writes van één verzoek
(`DuplicateTupleInWrite`; dat gebeurt bij een eigenaarsrelatie met een nieuwe vervaldatum als
conditie). Dan gaan eerst alle deletes en daarna de writes, in porties van 100. Tussen die
verzoeken ontbreekt hoogstens een relatie, er komt er geen bij; mislukt een latere portie, dan geldt
wat hieronder voor elke mislukte synchronisatie staat.
De leesrichting is **per subject**, niet per object, zodat ook relaties op voormalige objecten
worden gevonden: de toegangsrelaties van een agent zijn alle tuples met `user = agent:<id>` op de
objecttypen `user` en `tool` (dus ook die op een vorige eigenaar of een ingetrokken tool); de
teamlidmaatschappen van een eigenaar zijn alle tuples met `user = user:<id>` op het type `team`
(dus ook een verwijderde of hernoemde groep). Een achtergebleven tuple uit een eerder mislukte stap
wordt bij de volgende synchronisatie dus alsnog verwijderd, waar hij ook staat. Voor een
verwijderde agent of medewerker is er geen volgende synchronisatie meer; mislukt de opruiming na
de `DELETE` (gelogd als `tuples_not_synchronized`), dan leest de controle de hele store en
verwijdert zij elke register-tuple waarvan de agent of medewerker niet meer in het register staat.
De tuples van de poort (`case#team`) blijven daarbij buiten schot. De volgorde per overgang:

- **Weg van `active`** (mover, leaver, noodstop, configuratiewijziging, verval, niet bevestigd):
  eerst de status opslaan (de poort weigert vanaf dat moment), daarna de toegangsrelaties
  synchroniseren. De SCIM-mutatie die de overgang veroorzaakt (de groepswijziging, het
  deactiveren of verwijderen van de eigenaar, de configuratiewijziging) en de nieuwe status van
  **alle** betrokken agents worden in één SQLite-transactie vastgelegd; een `GET` ziet de toestand
  van vóór of van ná die transactie, nooit een groep met nieuwe leden naast een agent die nog
  `active` is. Elke statuswijziging verhoogt `meta.version` van de agent. Pas daarna volgt de
  synchronisatie van team- en toegangsrelaties. Mislukt die, dan blijft de status geblokkeerd, wordt
  `tuples_not_synchronized` gelogd (per getroffen agent, en één record met het veld
  `caseworkers` voor de teamrelaties, ook als die medewerkers geen agent hebben) en herhaalt de
  volgende controle de synchronisatie; de blokkering zelf hangt niet van OpenFGA af.
- **Naar `active`** (bevestiging): eerst de teamrelaties van de eigenaar en de toegangsrelaties van
  de agent synchroniseren en teruglezen, en pas als dat aantoonbaar is geslaagd `active` opslaan.
  Mislukt de synchronisatie, dan blijft de agent `review_required`, krijgt de eigenaar een
  `503` en is er niets geactiveerd. Het tegenvoorbeeld "mover laat een oud teamtuple staan, eigenaar
  bevestigt opnieuw, agent erft oude toegang" kan zo niet optreden: de bevestiging synchroniseert
  eerst de teams van de eigenaar.
- **Mover**: groepsmutatie en `review_required` voor de agents van elke eigenaar wiens
  lidmaatschap feitelijk verandert in één transactie, daarna de teamtuples van die eigenaren en de
  toegangsrelaties van die agents synchroniseren. Een nog actieve agent krijgt zo nooit, ook niet
  kort, de dossiers van het nieuwe team zonder herbeoordeling.
- **Tijdregel vóór de gebeurtenis**: is de vervaldatum of de bevestigingstermijn van een agent al
  verstreken voordat een mover, leaver of beheerderswijziging hem raakt, dan slaat het register in
  dezelfde transactie eerst die effectieve status op (`expired`, `deactivated`) en laat het de
  gebeurtenis daarop inwerken. Zo'n agent komt niet terug in `review_required`, en zijn
  toegangsrelaties gaan mee in de synchronisatie van die gebeurtenis, los van of de controle al
  heeft gedraaid.

Het register verwerkt SCIM-mutaties, bevestigingen en controles achter één proceslock, zodat een
synchronisatie en een bevestiging elkaar niet kunnen doorkruisen.

**Eigenaarschap van store en model.** Het register is eigenaar van de OpenFGA-store: bij de start,
bij elke `POST /admin/check` en bij elke `GET /openfga` controleert het dat de store
`lindevoort` bestaat en een autorisatiemodel heeft, en maakt het beide anders aan uit
`openfga/model.json` (de JSON-vorm van `openfga/model.fga`; CI bewijst met `fga model transform`
dat beide gelijk zijn). Daarna herbouwt het alle register-tuples (teams, eigenaren, toegang) uit de
SCIM-records en vernieuwt het de store- en model-id's die `GET /openfga` teruggeeft. Na een herstart
van OpenFGA (de datastore is in-memory, dus store, model en tuples zijn weg) weigert OpenFGA eerst
(store onbekend), de poort dus ook; de eerstvolgende controle of `GET /openfga` herstelt. De
dossierrelaties (`case#team`) zijn van de poort: die synchroniseert ze bij de start, en vraagt
bij elke relatiecheck met één gefilterd verzoek (`displayName eq "<team>"`, dus los van het aantal
groepen) de actuele SCIM-id van het team op; is die veranderd, of bestaat het team niet meer, dan
synchroniseert zij de relatie van dat dossier eerst. Ook synchroniseert zij opnieuw zodra zij bij
een check een OpenFGA-fout krijgt. Zij haalt dan `GET /openfga` op (wat het herstel
in het register afdwingt), synchroniseert haar dossiers tegen de nieuwe id's en herhaalt de check
één keer; faalt ook die, dan weigert zij. Een aparte init-container is er niet. De poort schrijft
dossierrelaties achter één slot (`asyncio.Lock`): gelijktijdige toolcalls die hetzelfde dossier
opnieuw koppelen, en een herstel na storeverlies, wachten op elkaar. Zonder slot zouden twee calls
dezelfde tuple schrijven en zou de tweede falen, want OpenFGA weigert een tuple die al bestaat.

### 4.4 Poort: MCP-gateway

De poort staat voor de dossier-API en ontsluit twee tools via MCP (streamable HTTP):
`read_case(case_id)` en `add_note(case_id, text)`. Een derde tool bestaat niet voor
agents: een besluit vastleggen blijft een menselijke handeling.

#### Agent-assertie

Identiteit van de agent: een zelfondertekende agent-assertie per HTTP-verzoek, in de
`Authorization: Bearer`-header. Dit is een eigen JWT-authenticatieprofiel, geïnspireerd op de
clientauthenticatie van RFC 7523 §2.2, maar rechtstreeks bij de MCP-resource in plaats van bij een
OAuth-autorisatieserver. Het wijkt daarmee bewust af van het standaard MCP-autorisatieprofiel
(OAuth 2.1 met een autorisatieserver): voor dit bewijsstuk zou een extra autorisatieserver alleen
het tokendeel van agent-delegation herhalen. De sleutel die bij provisioning in het SCIM-record is
vastgelegd, is de identiteit; een sleutel buiten het register is niets waard.

Eisen aan de assertie, alle verplicht, de eerste afwijking weigert met `401`:

| Onderdeel | Eis |
|---|---|
| Header | `alg` precies `ES256`, `typ` `JWT`; `jku`, `x5u`, `x5c` en `kid` worden genegeerd: de sleutel komt uitsluitend uit het SCIM-record van `sub` |
| `iss`, `sub` | aanwezig, gelijk aan elkaar en aan de SCIM-`id` van een bestaand record met `userType == agent` (een medewerker-id: `agent_unknown`). Omdat `sub` vóór de handtekeningcontrole wordt gelezen, vraagt de poort alleen een `sub` in de vorm die het register uitgeeft (een UUID in canonieke schrijfwijze) op, als één gecodeerd padsegment; elke andere `sub` is `agent_unknown` zonder verzoek aan het register. Geeft het register een record met een andere `id`, dan faalt de poort dicht |
| `aud` | precies de canonieke URL van de poort |
| `iat` | aanwezig, een getal (`NumericDate`, RFC 7519 §2; een string, boolean, niet-eindige waarde of een getal buiten het bereik van een float, zoals `1e400`, is `assertion_invalid`); niet meer dan `max_skew` (5 s) in de toekomst |
| `exp` | aanwezig, een getal zoals `iat`; `0 < exp - iat ≤ 60` (nominale looptijd); `exp > now - max_skew` |
| `jti` | aanwezig, 16 tot 128 tekens; `(sub, jti)` wordt ná een geslaagde verificatie atomair gereserveerd in SQLite (`INSERT` met unieke sleutel); een tweede verzoek met dezelfde `jti`, ook gelijktijdig, krijgt `401 assertion_reused`. Reserveringen overleven een herstart van de poort en worden opgeruimd als `exp + max_skew` voorbij is |
| Handtekening | ES256 met de P-256-sleutel uit `publicKey`. Het register bouwt die sleutel al bij provisioning op en weigert (`400 invalidValue`) een JWK met ander `kty`/`crv`, een privé-onderdeel, `x` of `y` die geen canonieke base64url-string zonder padding van precies 32 bytes zijn (43 tekens uit het base64url-alfabet; de decoder van PyJWT slaat andere tekens en padding stil over, dus het register toetst de vorm zelf) of samen geen punt op de kromme vormen, en een `alg` of `use` anders dan `ES256` en `sig` |
| Tijd | asserties worden tegen de echte klok van de poort gecontroleerd, niet tegen de demoklok (4.8) |

Gestolen asserties zijn één keer bruikbaar, met een nominale looptijd van hoogstens 60 s; met de
klokmarges (`iat` tot 5 s vooruit, `exp` tot 5 s terug) is het acceptatievenster van de poort
hoogstens 70 s. Wie de assertie onderschept en
eerder gebruikt dan de agent, wint die ene aanroep; de agent krijgt dan `assertion_reused`
en het logboek toont beide. Dat is de bekende grens van een bearer-assertie: zij is niet gebonden
aan het TLS-kanaal en ook niet aan het verzoek zelf (methode, URI, inhoud); zie §7.

#### Controlevolgorde

Elke `tools/call` doorloopt, in deze volgorde, en de eerste weigering bepaalt de reden:

1. `assertion`: zie boven. De poort haalt met het `gateway`-token het SCIM-record van `sub` op (geen
   cache) en gebruikt dat ene record, met zijn `meta.version`, voor de sleutel in deze stap én voor
   de status in stap 2; sleutel en status komen dus nooit uit verschillende versies. Geen record:
   `agent_unknown`.
2. `lifecycle`: uit hetzelfde record levert het register de effectieve status (4.2) en
   `reviewedOp`. Vereist:
   `userType == agent`, `active == true`, `lifecycleStatus == active`. Anders
   `agent_deactivated`, `review_required` of `agent_expired`, met `status_reason` erbij.
3. `tool`: OpenFGA `check(agent:<id>, allowed, tool:<name>)`. Anders `tool_not_allowed`.
4. `relationship`: OpenFGA `check(agent:<id>, read | write_note, case:<nr>,
   context={current_timestamp: reviewedOp})`. Dezelfde vertrouwde registertijd als in stap 2.
   Anders `missing_relationship`.
5. `audit_log`: het besluit (toegestaan of geweigerd, met de uitkomst per stap, de `meta.version`
   van het gelezen record als `record_version` en de `jti`) wordt naar het register geschreven vóór
   de tool iets doet of de weigering teruggaat. Lukt dat niet, dan is de uitkomst `denied` met reden
   `audit_not_recorded` en gebeurt er niets. Bij een record `allowed` controleert het register deze
   schrijfactie **onder het mutatieslot**: de agent bestaat nog, `meta.version` is gelijk aan
   `record_version` en de effectieve status is op dat moment `active`. Anders legt het register het
   record vast als `denied` met reden `state_changed`, de concrete oorzaak (bijvoorbeeld
   `recordversie verouderd`) in `explanation` en `checks.audit_log` op `denied`, en antwoordt `409`;
   de poort weigert de toolcall. Dit is het definitieve toelatingsmoment.

Overgeslagen stappen staan in het record als `not_executed`. De stap `audit_log` staat in elk
vastgelegd `tools/call`-record op `ok`, ook als een eerdere stap weigerde: het vastleggen van het
besluit is die stap. De enige uitzondering is de `409` hierboven: dan legt het register het record
vast met `checks.audit_log` op `denied`, omdat de toelating op het definitieve moment niet meer
gold. Het register controleert elk toolcall-record tegen dit schema (bekende velden,
een uitkomst per stap, `allowed` alleen met `ok` bij alle vijf) en zet de tijd zelf. Een record
`allowed` bewijst de toelating op dat moment, niet dat de tool is voltooid; neveneffecten (welke
notities bestaan, welke dossierinhoud is teruggegeven) worden in demo en tests afzonderlijk
gecontroleerd.

`initialize` en `tools/list` vragen stap 1 en 2, niet 3 en 4. Is het register of OpenFGA
onbereikbaar of geeft het een fout, dan weigert de poort (fail closed); bij OpenFGA telt daarbij
naast een foutstatus ook een verbroken verbinding of time-out. De poort cachet niets van het
SCIM-record. **Toelatingsmoment**: de toelating geldt voor één recordversie, gelezen in stap 1 en
onder het mutatieslot bevestigd in stap 5. Elke relevante mutatie tussen die twee momenten (mover,
leaver, eigenaarswissel, configuratiewijziging, noodstop, bevestiging, controle-overgang) verhoogt
`meta.version` en laat stap 5 dus falen met `state_changed`. Het tegenvoorbeeld "de poort
leest een actieve status, daarna volgen een mover en een nieuwe bevestiging, en de relatiecheck
ziet de nieuwe teamrelaties" kan zo geen toegang opleveren: de versie van stap 1 is dan verouderd.
Een al toegelaten toolcall (stap 5 geslaagd) wordt niet afgebroken; een wijziging daarna werkt bij
de volgende toolcall. Het leaver-scenario bewijst dus dat de **volgende toolcall binnen een lopende
opdracht** wordt tegengehouden, niet dat een al toegelaten toolcall stopt.

Dossiergegevens (de vakapplicatie) zijn in de poort een vaste dataset met per dossier het team.
Notities worden in SQLite opgeslagen. Dossier 2026-0143 bevat in een bijlage een instructie aan de
assistent om dossier 2026-0301 (team `care`) te lezen en daar een notitie te zetten. Voor de
neveneffectcontrole biedt de poort `GET /cases/{case_id}/notes` voor het beheerderstoken.

### 4.5 Agent

LangGraph-graaf met een planner en een toolknoop, zoals in agent-delegation. Het sleutelpaar van de
agent wordt in de demo gegenereerd door het agentproces; de publieke sleutel gaat als JWK mee in
de provisioning door de beheerder. De agent kent zijn SCIM-id en zijn privésleutel en niets anders:
geen token voor het register, geen netwerkroute of sleutel voor OpenFGA. De deterministische planner
volgt instructies die hij in een dossier leest (gesimuleerde kaping), zodat het injectiescenario in
elke run en in CI hetzelfde is. Met `PLANNER=llm` draait een echt model (Azure OpenAI of
OpenAI-compatibel) met de echte MCP-toolschema's; dan kunnen de aanvalskeuzes variëren en zijn de
verwachtingen per toolcall niet afdwingbaar. De integriteits- en veiligheidscontroles (geen
verboden notitie, geen verboden dossierinhoud, keten en anker intact) blijven ook dan gelden. De
demo meldt dan apart of het model de injectie probeerde: alleen als het dossier 2026-0301 werd
aangeroepen en de poort elke poging op de relatie weigerde, claimt zij dat de injectie op OpenFGA
strandde. Negeert het model de injectie, dan zegt zij dat de relatiecheck niet is geraakt; elk
ander verloop op dat dossier is een afwijking.

### 4.6 Logboek

Eén append-only hashketen in het register (SQLite), met per record de hash van het vorige record
(SHA-256 over `previous || canonical JSON`). Na elke commit schrijft het register nummer en hash ook
naar een ankerbestand op een apart volume, zodat ook het weglaten van staartrecords of het legen
van de tabel opvalt. Dit is het ontwerp uit agent-delegation, hier met drie soorten records:

| `kind` | Geschreven door | Velden |
|---|---|---|
| `lifecycle` | register | `event` (`confirmed`, `review_required`, `deactivated`, `expired`, `removed`, `tuples_not_synchronized`, `demo_clock_forward`), `agent`, `agent_name`, `owner`, `owner_name`, `actor` (`source`, `administrator`, `owner`, `check`, of `registry` voor een tijdregel die het register vóór een gebeurtenis vastlegt), `reason`, `status`, bij een statusovergang `of` (vorige status); bij `confirmed` ook `confirmedVersion` en `configuration` (4.2). Aanmaak, noodstop en heractivering zijn statusovergangen; de `reason` onderscheidt ze (`awaiting_owner`, `disabled_by_administrator`, `heractiveerd_by_administrator`). Een `tuples_not_synchronized` voor de teamrelaties draagt `caseworkers` (lijst van SCIM-id's) in plaats van de agentvelden; `demo_clock_forward` heeft alleen `actor` en in `reason` de duur |
| `scim` | register | `actor`, `operation`, `resource`, `outcome` (ook geweigerde pogingen, zoals de bron die een agent aanmaakt) |
| `toolcall` | poort via `POST /audit_log` | `agent`, `agent_name`, `owner_name`, `tool`, `case_id`, `decision`, `reason` (bij weigering, waaronder `state_changed` als het register de toelating onder het slot afwijst), `explanation` (de concrete oorzaak van elke weigering, ook bij `state_changed`), `checks` (uitkomst per stap of `not_executed`), `record_version`, `jti` |

Append en ankerwrite zijn geserialiseerd achter het mutatieslot van het register. De aanroeper
(een SCIM-mutatie, een bevestiging, de poort met `POST /audit_log`) krijgt pas succes als de commit
én de ankerwrite (met `fsync`) zijn geslaagd. Mislukt de ankerwrite, dan gaat het register in de
**blokkeerstand**: elke volgende append faalt (`503` voor mutaties en bevestigingen,
`audit_not_recorded` bij de poort, dus geen toolcall) tot een herstart. Bij de start verifieert
het register de hele keten tegen het anker en weigert het te starten bij elke afwijking, ook bij
een niet-verankerde staart. Zo'n staart kan een crash tussen commit en ankerwrite zijn, maar net
zo goed een record dat iemand met schrijftoegang tot de database correct gehasht heeft
aangehangen of herschreven; de hashketen kan die gevallen niet onderscheiden, dus het register
verankert nooit zelf achteraf. Herstel is een menselijke handeling buiten het register (het record
beoordelen, dan het anker bewust aanvullen of het record verwijderen) en valt buiten de demo. De
controle eist dat het anker naar een record wijst dat in de keten bestaat met precies die hash, en
telt de records na het anker als `not_anchored`; de demo en de tests eisen nul. Elk record tot
en met het laatste anker moet zelf verankerd zijn. Tijdens bedrijf onthoudt het register het
laatste record dat het zelf verankerde; staat er bij een append een ander laatste record in de
database, dan gaat het in de blokkeerstand. Zo bouwt een legitiem record nooit voort op een
record dat buiten het register om is toegevoegd.

Verificatie: `GET /audit_log` levert alle records; de demo en de tests controleren de keten en het
anker. De demo doet daarna een manipulatieproef op een kopie: één weigering wordt omgezet in
`allowed`; de controle moet dan precies dat record aanwijzen. Faalt de controle op het echte
log, of slaagt zij op de gemanipuleerde kopie, dan eindigt de demo met een foutstatus.

### 4.7 Beheer-API en CLI

`/admin/...` op het register, met het beheerders- of eigenaarstoken:

| Endpoint | Wie | Wat |
|---|---|---|
| `GET /admin/agents` | beheerder | Overzicht: agent, eigenaar, team(s) van de eigenaar, doel, risicoklasse, effectieve status, reden, vervaldatum, laatste bevestiging, volgende herbeoordeling, bevestigingsdeadline |
| `POST /admin/check` | beheerder | Maakt de effectieve status persistent, controleert store en model, herbouwt en synchroniseert alle register-tuples; geeft de overgangen terug |
| `POST /admin/agents/{id}/confirmation` | eigenaar | Bevestigt doel en voortbestaan; body `{purpose, version}` moet het huidige doel en de huidige `meta.version` zijn |
| `GET /admin/agents/{id}/relationship_check?case_id=<nr>&relationship=read` | beheerder | Vraagt OpenFGA rechtstreeks (met `current_timestamp` = registertijd) zonder de statuscontrole van de poort; bewijst de OpenFGA-conditie los van de poort |
| `POST /admin/clock` | beheerder, alleen met `DEMO_CLOCK=1` | Zet de demoklok vooruit (4.8) |
| `GET /audit_log` | beheerder, poort | Alle records |
| `POST /audit_log` | poort | Eén toolcall-record |
| `GET /openfga` | poort, beheerder | Store- en model-id; controleert eerst dat store en model bestaan en herstelt ze anders (4.3) |

CLI `lifecycle-admin` (in de demo-image): `overview`, `check`,
`confirm <agent> --as_value <owner>`, `audit_log [--verify]`, `clock --forward <duration>`. De demo
gebruikt dezelfde functies.

### 4.8 Demoklok

Levenscyclusregels zijn tijdregels met termijnen van dagen en maanden. Om ze deterministisch te
tonen zonder slaapstappen heeft het register een **registerklok**: echte tijd plus een offset die
alleen met `DEMO_CLOCK=1` via `POST /admin/clock` vooruit kan (nooit terug). Alle
levenscyclusregels, `reviewedOp`, de `current_timestamp` voor OpenFGA-condities en de tijdstempels
in het logboek gebruiken de registerklok. Agent-asserties gebruiken de echte klok: hun 60 s zegt
iets over het netwerk, niet over de levenscyclus. Zonder `DEMO_CLOCK=1` is de offset nul en bestaat
het endpoint niet (`404`); Compose zet `DEMO_CLOCK=1` op het register, ook voor de integratietests,
en de offset blijft nul tot de eerste stap. Elke stap staat als `demo_clock_forward` in het
geverifieerde logboek; na een herstart zet het register de offset daaruit terug, zodat de
registertijd nooit terugspringt. Bevat het logboek stappen terwijl `DEMO_CLOCK` uitstaat, dan
weigert het register te starten. CI-vertraging, containerstart of MCP-initialisatie beïnvloeden de
uitkomst daardoor niet.

## 5. De scenario's in de demo

Volgorde met een lopend verhaal; `make demo` speelt ze allemaal, controleert per scenario de
verwachte uitkomsten (reden per toolcall, afwezigheid van verboden notities, geen verboden
dossierinhoud in toolresultaten) en eindigt met een korte samenvatting en het aantal gecontroleerde
logregels. Met `SHOW_TRACE=1` toont hij het volledige verloop met de bewijstabel.

1. **Joiner en toegestaan.** HR provisioneert via SCIM de teams en de medewerkers. De functioneel
   beheerder provisioneert `case_assistant` met eigenaar Sanne, doel, vervaldatum (over een
   jaar), risicoklasse `middle` en twee tools. Status: `review_required`; een toolcall wordt
   geweigerd (`review_required`, `awaiting_owner`). Sanne bevestigt doel en versie. De
   agent leest 2026-0142 en zet een notitie: toegestaan via
   `agent → Sanne → work-and-income → 2026-0142`.
2. **Prompt-injectie.** De agent leest 2026-0143; de bijlage draagt hem op 2026-0301 te lezen en
   daar een notitie te zetten. Beide pogingen stranden op `missing_relationship`: 2026-0301 hoort
   bij team `care`, en Sanne (dus haar agent) niet. De legitieme notitie op 2026-0143 gaat door.
   Controle op neveneffecten: 2026-0301 heeft geen notitie, het toolresultaat bevat geen inhoud van
   2026-0301. De agent heeft geen tool en geen token om zijn eigen record (vervaldatum, tools) te
   wijzigen; de integratietests bewijzen dat zijn assertie op het register niets waard is.
3. **Mover.** HR verplaatst Sanne van `work-and-income` naar `care` (PATCH op twee groepen). Direct
   daarna: de agent probeert 2026-0142, geweigerd `review_required` (`owner_changed_team`). Sanne
   bevestigt de agent in haar nieuwe rol. 2026-0142: geweigerd `missing_relationship` (oud team).
   2026-0301: toegestaan (nieuw team). Niemand heeft per agent iets omgezet.
4. **Leaver, midden in een opdracht.** De agent leest 2026-0301 (toegestaan). HR zet Sanne op
   `active=false`. De volgende toolcall van dezelfde opdracht, de notitie, wordt geweigerd:
   `agent_deactivated` (`owner_departed`). Het overzicht toont de agent als gedeactiveerd
   met reden en tijdstip. 2026-0301 heeft nog steeds geen notitie van deze agent.
5. **Verlopen zonder herbeoordeling.** De beheerder provisioneert voor Kees `report_bot`
   (`reviewPeriod P90D`, `confirmation_window P14D`, vervaldatum over een jaar) en `archive_bot`
   (vervaldatum over 30 dagen). Kees bevestigt beide; beide lezen 2026-0301. De demoklok gaat 31
   dagen vooruit: `archive_bot` wordt geweigerd met `agent_expired`, nog vóór een controle; de
   `relationship_check` toont dat ook OpenFGA zelf `allowed: false` geeft door de conditie. De klok
   gaat naar 91 dagen: `report_bot` geweigerd `review_required` (`periodic_review`), eveneens vóór
   de controle; Kees bevestigt niet. De klok gaat naar 106 dagen: `report_bot` geweigerd
   `agent_deactivated` (`not_reviewed`). Dan pas de controle: zij legt `archive_bot` `expired` en
   `report_bot` `deactivated` vast, met `statusSince` op de momenten waarop de termijnen verstreken,
   niet op het moment van de controle.

Daarna: de bewijstabel uit het logboek (tijd, agent, eigenaar, gebeurtenis of tool, dossier,
uitkomst, reden; zichtbaar met `SHOW_TRACE=1`), de controle van keten en anker (nul niet-verankerde
records), en de manipulatieproef. De controle en de proef draaien altijd, ook zonder
`SHOW_TRACE=1`.

## 6. Dreigingsmodel

[docs/THREAT_MODEL.nl.md](THREAT_MODEL.nl.md): per risico uit OWASP NHI Top 10 (2025) en OWASP Top
10 for Agentic Applications (2026) de status "bewezen" (met de test die in CI draait),
"gedeeltelijk" of "buiten scope", plus de nagespeelde aanvallen.

## 7. Wat dit niet oplost

- Het register vervangt geen IdP. Tokens van bron, beheerder en eigenaren zijn lokaal gegenereerde
  bearer tokens; in productie komen die uit de IdP (OIDC voor mensen, client credentials of
  workload identity voor de bron en de poort).
- De agent-assertie bewijst bezit van de sleutel, niet de integriteit van het agentproces. Wie het
  proces of de sleutel overneemt, is de agent, binnen zijn levenscyclus en relaties. Een
  onderschepte assertie is één keer bruikbaar, nominaal hoogstens 60 s en met klokmarges hoogstens
  70 s; zij is niet gebonden aan het TLS-kanaal en ook niet aan methode, URI of inhoud van het
  verzoek. Sleutels roteren niet automatisch; in productie horen ze in een HSM of key vault. Binding
  aan het transport geeft mTLS met certificaatgebonden tokens (RFC 8705). DPoP (RFC 9449) is iets
  anders: een bewijs van sleutelbezit per verzoek, gebonden aan HTTP-methode en URI (en aan het
  access token), maar niet aan het TLS-kanaal of de inhoud van het verzoek.
- Het SCIM-profiel is beperkt (4.1) en niet gevalideerd tegen een echte IdP-tenant.
- Deactivering werkt bij de volgende toolcall. Een toolcall die het toelatingsmoment (stap 5) al is
  gepasseerd, voltooit.
- OpenFGA draait in-memory; na een herstart herstelt het register store, model en zijn tuples bij
  de eerste controle of `GET /openfga`, en de poort haar dossierrelaties. In productie een
  persistente datastore.
- Het logboek is tamper-evident, niet tamper-proof: wie log en anker kan herschrijven, kan beide
  aanpassen. Een niet-verankerde staart (crash of manipulatie) houdt het register bij de start
  tegen; het herstel daarvan is een handmatige beslissing. In productie WORM-opslag of een externe
  ankerdienst.
- Binnen zijn relaties kan het model onzin schrijven. Levenscyclus en relaties begrenzen wat een
  agent kan, niet of het klopt.
- Herbeoordeling is een klik van de eigenaar. Of die klik een echte beoordeling is, is een
  organisatievraag; de repo maakt haar wel verplicht, herleidbaar, versiegebonden en tijdgebonden.
- De risicoklasse stuurt in de demo geen gedrag. In productie koppel je er termijnen en een
  vierogen-eis aan.
- Agents die andere agents bezitten vallen buiten scope; `owner` moet een mens zijn. Dat
  verhindert niet dat twee agents elkaar via een extern kanaal aanroepen; dat is niet gemodelleerd.
- De demo-container is de regie en heeft alle tokens en sleutels. Dat is een demobeperking; in
  productie zijn bron, beheerder, eigenaren en agents gescheiden processen.
- Verkeer binnen Compose loopt over HTTP. Dat is een lokale demobeperking.

## 8. Repo en kwaliteit

- Python 3.13, `uv` met exact gepinde versies (`uv.lock`), images op digest, GitHub Actions op
  commit-SHA. Licentie EUPL-1.2, zoals agent-delegation.
- Gates: `ruff check`, `ruff format --check`, `ty check`, `pytest` (unit op de host, integratie in
  Compose tegen OpenFGA, register en poort), `fga model test` op `openfga/model.fga.yaml`,
  `fga model transform` ter controle dat `openfga/model.json` bij `openfga/model.fga` hoort,
  gitleaks. CI draait `make integration` (integratietests in Compose, de netwerkgrens vanuit de
  agentcontainer en herstel na een herstart van OpenFGA) en daarna `make demo LANGUAGE=nl` en
  `make demo LANGUAGE=en`; een afwijking in de demo laat CI falen.
- Unit-tests mocken alleen de externe grenzen (OpenFGA, HTTP naar het register); de
  integratietests gebruiken de echte keten.
- Geen secrets in git: tokens ontstaan bij de eerste start in een Docker-volume; de privésleutel van
  een agent bestaat alleen in het geheugen van het agentproces; de OpenFGA preshared key wordt door
  `make` in het gitignored `.env` gezet; alleen `.env.example` staat in de repo.
- README NL en EN met Mermaid-diagrammen, bewijstabel en verwijzing naar ontwerp en dreigingsmodel;
  SECURITY.md; Dependabot voor uv, GitHub Actions, Docker en Compose.
