# QAH title bitmap banks

Derived from official Onest variable font (The Onest Project Authors), SIL OFL 1.1;
see the unmodified Onest-OFL.txt. Input Onest-source.ttf SHA256
966c5c29b4755da84b6854d5c21dd4eaa2420225d0e9874de602de176d4a9f31.
These QAH bitmaps contain printable ASCII, Russian Cyrillic (66), and №.
Both weights use the same 16-row raster cell and baseline 12; rasterizer
selects 11 ppem for both to fit all outline extrema without clipping.
Only window caption text and the Pulser heading use these banks so far.

Reproduce with FreeType 2.15.0:
`cc -std=c17 -O2 tools/fonts/generate-onest-ui.c $(pkg-config --cflags --libs freetype2) -o rasterize`,
then `./rasterize Onest-source.ttf qah_onest_400.bin 400` and
`./rasterize Onest-source.ttf qah_onest_600.bin 600`.
The original TTF is not redistributed.
