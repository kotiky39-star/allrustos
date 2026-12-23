/* SPDX-License-Identifier: MIT */
/* Reproduce QAH UI slice's 16 ppem glyph bank with measured 16-row baseline cell from the pinned public Onest
 * Variable TTF. This program never installs or reads system fonts. */
#include <ft2build.h>
#include FT_FREETYPE_H
#include FT_MULTIPLE_MASTERS_H
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { NUM = 162, CELL_H = 16, MAX_GLYPH_W = 22, MAX_SOURCE_ROWS = 22, HEADER = 8, INDEX_STRIDE = 6 };
typedef struct {
    int width, left, top, rows, advance;
    uint8_t bits[MAX_SOURCE_ROWS * MAX_GLYPH_W];
} Glyph;

static unsigned codepoint(int n) {
    if (n < 95) return (unsigned)(0x20 + n);
    if (n < 159) return (unsigned)(0x0410 + n - 95);
    return n == 159 ? 0x0401u : n == 160 ? 0x0451u : 0x2116u;
}

static int read_glyph(FT_Face face, unsigned cp, Glyph *out) {
    const FT_UInt index = FT_Get_Char_Index(face, cp);
    if (!index || FT_Load_Glyph(face, index, FT_LOAD_NO_BITMAP | FT_LOAD_TARGET_LIGHT) ||
        FT_Render_Glyph(face->glyph, FT_RENDER_MODE_NORMAL)) return 0;
    FT_GlyphSlot slot = face->glyph;
    const FT_Bitmap bitmap = slot->bitmap;
    if (slot->advance.x <= 0 || slot->advance.x > UINT16_MAX ||
        slot->bitmap_left < -20 || slot->bitmap_left > 20 ||
        bitmap.rows > MAX_SOURCE_ROWS || bitmap.width > MAX_GLYPH_W ||
        (!!bitmap.width != !!bitmap.rows)) return 0;
    if (bitmap.width && (bitmap.pixel_mode != FT_PIXEL_MODE_GRAY || bitmap.num_grays != 256 ||
        bitmap.pitch < (int)bitmap.width || !bitmap.buffer)) return 0;
    *out = (Glyph){
        .width = (int)bitmap.width, .left = slot->bitmap_left, .top = slot->bitmap_top,
        .rows = (int)bitmap.rows, .advance = (int)slot->advance.x,
    };
    for (int j = 0; j < out->rows; ++j) {
        memcpy(out->bits + j * out->width, bitmap.buffer + j * bitmap.pitch, (size_t)out->width);
    }
    return out->width || cp == 0x20;
}
static void word(uint8_t *d, unsigned v) { d[0] = (uint8_t)v; d[1] = (uint8_t)(v >> 8); }

int main(int argc, char **argv) {
    if (argc != 4) return 2;
    FT_Library library = NULL;
    FT_Face face = NULL;
    FT_MM_Var *axes = NULL;
    FT_Int major, minor, patch;
    if (FT_Init_FreeType(&library)) return 3;
    if (FT_New_Face(library, argv[1], 0, &face) || face->num_faces != 1 ||
        !face->family_name || strcmp(face->family_name,"Onest") ||
        FT_Select_Charmap(face, FT_ENCODING_UNICODE)) return 4;
    if (FT_Get_MM_Var(face, &axes) || axes->num_axis != 1 ||
        axes->axis[0].tag != FT_MAKE_TAG('w','g','h','t')) return 5;
    const int bold = !strcmp(argv[3], "600");
    if (!bold && strcmp(argv[3], "400")) return 2;
    const int weight_px = bold ? 600 : 400;
    FT_Fixed weight = (FT_Fixed)weight_px * 65536L;
    if (weight < axes->axis[0].minimum || weight > axes->axis[0].maximum ||
        FT_Set_Var_Design_Coordinates(face, 1, &weight)) return 6;
    if (FT_Done_MM_Var(library, axes)) return 7;
    FT_Library_Version(library, &major, &minor, &patch);
    printf("FreeType %d.%d.%d weight=%d target=LIGHT cell=%d\n",major,minor,patch,weight_px,CELL_H);

    Glyph glyphs[NUM];
    int found = 0, ppem, baseline = 0;
    for (ppem = 11; ppem >= 11; --ppem) {
        int upper=0, lower=0;
        if (FT_Set_Pixel_Sizes(face, 0, (FT_UInt)ppem)) return 8;
        int all = 1;
        for (int n = 0; n < NUM; ++n) {
            if (!read_glyph(face,codepoint(n),&glyphs[n])) { all=0; break; }
            if (glyphs[n].top > upper) upper = glyphs[n].top;
            if (glyphs[n].rows - glyphs[n].top > lower) lower = glyphs[n].rows - glyphs[n].top;
        }
        if (!all) return 9; /* do not hide missing/malformed glyphs behind rescaling */
        printf("try ppem=%d above=%d below=%d\n",ppem,upper,lower);
        if (upper + lower <= CELL_H) {
            baseline=12;
            found=1;
            break;
        }
    }
    if (!found) return 10;

    /* x-side bearing and exact 26.6 advance per scalar; alpha row-major
     * per ink-column bounding box, padded vertically to one shared baseline. */
    uint8_t result[HEADER + NUM*INDEX_STRIDE + NUM*CELL_H*MAX_GLYPH_W] = {
        'Q','F','1','6',1,CELL_H
    };
    result[6]=(uint8_t)ppem;
    result[7]=(uint8_t)baseline;
    size_t off = HEADER + NUM*INDEX_STRIDE;
    for (int n=0; n<NUM; ++n) {
        const Glyph *g=&glyphs[n];
        uint8_t *row=result+HEADER+n*INDEX_STRIDE;
        if (off > UINT16_MAX) return 11;
        row[0]=(uint8_t)g->left;
        row[1]=(uint8_t)g->width;
        word(row+2,(unsigned)g->advance);
        word(row+4,(unsigned)off);
        for (int y=0;y<g->rows;++y) {
            const int dst=baseline-g->top+y;
            if (dst<0 || dst>=CELL_H) return 12;
            memcpy(result+off+dst*g->width,g->bits+y*g->width,(size_t)g->width);
        }
        off+=(size_t)(CELL_H*g->width);
        printf("U+%04X left=%d width=%d advance64=%d top=%d height=%d\n",
            codepoint(n),g->left,g->width,g->advance,g->top,g->rows);
    }
    if (off>UINT16_MAX) return 13;
    FILE *f=fopen(argv[2],"wbx");
    if (!f) return 14;
    if (fwrite(result,1,off,f)!=off || fclose(f)!=0) return 15;
    printf("glyphs=%d cell=%d ppem=%d baseline=%d bytes=%zu\n",NUM,CELL_H,ppem,baseline,off);
    if (FT_Done_Face(face) || FT_Done_FreeType(library)) return 16;
    return 0;
}
