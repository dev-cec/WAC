# Fonts of the cover page

The fonts of the cover page drawn by `../wac-style.tex`, identified on the former
cover pictures (overlaid on their glyphs and calibrated on their widths). All
are under the SIL Open Font License 1.1 (`OFL-*.txt`), which allows them to be
redistributed with the documents; none declares a Reserved Font Name.

| File | Font, from the variable font of Google Fonts | Used for |
|---|---|---|
| `NunitoSans-450.ttf` | Nunito Sans, wght 450, wdth 100, opsz 12, YTLC 500 | publisher line, subtitle |
| `Figtree-SemiBold.ttf` | Figtree, wght 600 | WAC's document title |
| `Montserrat-Medium.ttf` | Montserrat, wght 500 | labels and motto, letter-spaced |
| `Montserrat-ExtraBold.ttf` | Montserrat, wght 800 | product name (and WAE's title) |

Each static file is an instance of the variable font of
https://github.com/google/fonts (`ofl/nunitosans`, `ofl/figtree`,
`ofl/montserrat`), made by fontTools:

    python3 -m fontTools.varLib.instancer "Montserrat[wght].ttf" wght=800 -o Montserrat-ExtraBold.ttf

The same folder lies in WAE's doc/ and WAC's, byte for byte (WAE's check-shared.sh).
