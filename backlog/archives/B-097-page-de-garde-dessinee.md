# B-097 — Page de garde dessinée par le modèle, et non plus collée en image

| Statut | Priorité | Effort |
|---|---|---|
| fait (1f9c7e6f) | P2 | moyen |

## Pourquoi
Demande de l'utilisateur (2026-12-04) : « remplacer la mise en page actuelle
par un vrai template en conservant le modèle actuel. Remplacer toutes les
images title_page par une image de fond et du texte dans le template comme
pour events ». Les pages de garde étaient dix images entières (une par
document et par langue), repeintes par `translate-cover.py` et
`retitle-cover.py` à chaque changement d'un mot : le texte n'était ni
sélectionnable ni corrigeable dans le source.

## Fonctionnement
- `doc/cover-background.png` : l'ancienne couverture dont tout le texte a été
  effacé (interpolation ligne à ligne entre les bords de chaque bloc, comme
  le faisait `translate-cover.py`) ; un seul fond pour les deux langues.
- `doc/wac-style.tex` (partagé avec WAE au caractère près) : `\coverpage`
  pose le fond (même placement qu'avant : remonté de 4 mm) puis les textes,
  en pixels de l'image ; `\covertitle{…}` et `\coversubtitle{…\\…}` règlent
  ce qui change d'un document à l'autre ; la langue est celle de babel
  (`british` = anglais).
- `doc/cover-layout.tex` (propre au projet) : textes FR/EN, couleurs, corps,
  positions, mesurés sur l'ancienne couverture.
- `doc/fonts/` (partagé avec WAE) : Nunito Sans 450, Figtree 600, Montserrat
  500 et 800, instances statiques des polices variables de Google Fonts,
  licences OFL jointes ; identifiées sur l'ancienne couverture (superposition
  des glyphes, chasse calibrée sur la largeur des lignes).

## Référence indépendante
Rendu de la page 1 à 1 024 px de large, comparé côte à côte à l'ancienne
image (même décalage de 4 mm) : mêmes lignes, mêmes positions, mêmes corps,
mêmes couleurs. Seul écart trouvé et corrigé : les espaces des libellés
espacés, perdus par `\text_map_inline:nn`.

## Critères d'acceptation
- [x] Les dix documents compilent par `doc/build-docs.sh`, 0 Overfull.
- [x] Plus aucune image de page de garde, ni script ou gabarit pour les repeindre.
- [x] README et commentaires d'en-tête des documents à jour.

## Journal
- 2026-12-04 : fonds effacés, polices instanciées, `\coverpage` réécrit ;
  `british` n'était pas reconnu par une comparaison `\ifx` (catégories des
  caractères de `\languagename`), corrigé par `\str_if_eq:eeTF`. Dix PDF :
  0 Overfull.
