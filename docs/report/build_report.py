#!/usr/bin/env python3
"""Build docs/report.docx and docs/report.pdf (final project report).

    python docs/report/build_report.py

Needs python-docx, LibreOffice (soffice) and pdftotext. The document is built
twice: the first PDF is used to find the page of every heading, the second
build writes those page numbers into the table of contents.
"""
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK, WD_TAB_ALIGNMENT, WD_TAB_LEADER
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

sys.path.insert(0, str(Path(__file__).parent))
from content import ABSTRACT_EN, ABSTRACT_ET, ABBREVIATIONS, BODY, TITLE  # noqa: E402

DOCS = Path(__file__).resolve().parents[1]
FONT = "Times New Roman"
MONO = "Courier New"
TEXT_WIDTH_CM = 16.0


# --------------------------------------------------------------------------- helpers

def set_font(run, name=FONT, size=None, bold=None, italic=None):
    run.font.name = name
    rpr = run._element.get_or_add_rPr()
    fonts = rpr.find(qn("w:rFonts"))
    if fonts is None:
        fonts = OxmlElement("w:rFonts")
        rpr.append(fonts)
    for attr in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        fonts.set(qn(attr), name)
    if size is not None:
        run.font.size = Pt(size)
    if bold is not None:
        run.bold = bold
    if italic is not None:
        run.italic = italic


def shade(element_pr, fill):
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    element_pr.append(shd)


INLINE = re.compile(r"(\*\*.+?\*\*|`.+?`|\*[^*]+?\*)")


def add_inline(paragraph, text, size=None):
    for part in INLINE.split(text):
        if not part:
            continue
        if part.startswith("**"):
            set_font(paragraph.add_run(part[2:-2]), size=size, bold=True)
        elif part.startswith("`"):
            set_font(paragraph.add_run(part[1:-1]), name=MONO, size=(size or 12) - 1.5)
        elif part.startswith("*") and len(part) > 2:
            set_font(paragraph.add_run(part[1:-1]), size=size, italic=True)
        else:
            set_font(paragraph.add_run(part), size=size)


def add_field(paragraph, instr):
    run = paragraph.add_run()
    for tag, text in (("begin", None), (None, instr), ("separate", None), (None, "1"), ("end", None)):
        if tag:
            el = OxmlElement("w:fldChar")
            el.set(qn("w:fldCharType"), tag)
        elif text == instr:
            el = OxmlElement("w:instrText")
            el.set(qn("xml:space"), "preserve")
            el.text = f" {instr} "
        else:
            el = OxmlElement("w:t")
            el.text = text
        run._element.append(el)
    set_font(run, size=11)


class Report:
    def __init__(self, pages):
        self.pages = pages              # heading text -> page number (from previous pass)
        self.doc = Document()
        self.toc = []                   # (level, text) in order
        self.table_no = 0
        self.figure_no = 0
        self._setup()

    # ---- document setup
    def _setup(self):
        sec = self.doc.sections[0]
        sec.page_height, sec.page_width = Cm(29.7), Cm(21.0)
        sec.top_margin, sec.bottom_margin = Cm(2.5), Cm(2.5)
        sec.left_margin, sec.right_margin = Cm(3.0), Cm(2.0)
        sec.different_first_page_header_footer = True
        footer = sec.footer.paragraphs[0]
        footer.alignment = WD_ALIGN_PARAGRAPH.CENTER
        add_field(footer, "PAGE")

        styles = self.doc.styles
        normal = styles["Normal"]
        normal.font.name, normal.font.size = FONT, Pt(12)
        normal.element.rPr.rFonts.set(qn("w:eastAsia"), FONT)
        pf = normal.paragraph_format
        pf.line_spacing, pf.space_after, pf.space_before = 1.5, Pt(6), Pt(0)
        pf.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY

        for name, size, before, after in (("Heading 1", 16, 0, 18), ("Heading 2", 13, 18, 6),
                                          ("Heading 3", 12, 12, 6)):
            st = styles[name]
            st.font.name, st.font.size, st.font.bold = FONT, Pt(size), True
            st.font.italic = False
            st.font.color.rgb = RGBColor(0, 0, 0)
            st.element.rPr.rFonts.set(qn("w:eastAsia"), FONT)
            st.element.rPr.rFonts.set(qn("w:ascii"), FONT)
            st.element.rPr.rFonts.set(qn("w:hAnsi"), FONT)
            st.paragraph_format.space_before = Pt(before)
            st.paragraph_format.space_after = Pt(after)
            st.paragraph_format.keep_with_next = True
            st.paragraph_format.line_spacing = 1.15
            st.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT

        for name in ("List Bullet", "List Number"):
            st = styles[name]
            st.font.name, st.font.size = FONT, Pt(12)
            st.paragraph_format.space_after = Pt(3)
            st.paragraph_format.line_spacing = 1.5

    # ---- blocks
    def heading(self, text, level=1, toc=True, new_page=None):
        if new_page is None:
            new_page = level == 1
        p = self.doc.add_heading(level=level)
        p.paragraph_format.page_break_before = new_page
        set_font(p.add_run(text), size={1: 16, 2: 13, 3: 12}[level], bold=True)
        if toc:
            self.toc.append((level, text))
        return p

    def para(self, text, align=None, size=None, space_after=None, indent=None):
        p = self.doc.add_paragraph()
        add_inline(p, text, size=size)
        if align == "center":
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        elif align == "left":
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        if space_after is not None:
            p.paragraph_format.space_after = Pt(space_after)
        if indent:
            p.paragraph_format.left_indent = Cm(indent)
        return p

    def bullets(self, items, numbered=False):
        for item in items:
            p = self.doc.add_paragraph(style="List Number" if numbered else "List Bullet")
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            add_inline(p, item)

    def code(self, text):
        lines = text.strip("\n").split("\n")
        for i, line in enumerate(lines):
            p = self.doc.add_paragraph()
            pf = p.paragraph_format
            pf.line_spacing, pf.space_before, pf.space_after = 1.0, Pt(0), Pt(0)
            pf.left_indent = Cm(0.4)
            pf.alignment = WD_ALIGN_PARAGRAPH.LEFT
            pf.keep_with_next = i < len(lines) - 1
            if i == len(lines) - 1:
                pf.space_after = Pt(8)
            shade(p._p.get_or_add_pPr(), "F2F2F2")
            set_font(p.add_run(line if line else " "), name=MONO, size=8.5)

    def caption(self, kind, text, keep_next):
        p = self.doc.add_paragraph()
        p.paragraph_format.keep_with_next = keep_next
        p.paragraph_format.line_spacing = 1.15
        p.paragraph_format.space_before = Pt(6)
        p.paragraph_format.space_after = Pt(6 if keep_next else 12)
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        set_font(p.add_run(f"{kind} "), size=11, bold=True)
        add_inline(p, text, size=11)

    def table(self, caption, headers, rows, widths, size=9.5):
        self.table_no += 1
        self.caption(f"Table {self.table_no}.", caption, keep_next=True)
        t = self.doc.add_table(rows=1, cols=len(headers))
        t.style = "Table Grid"
        t.alignment = WD_TABLE_ALIGNMENT.CENTER
        t.autofit = False
        scale = TEXT_WIDTH_CM / sum(widths)
        widths = [Cm(w * scale) for w in widths]

        def fill(cell, text, bold=False, header=False):
            p = cell.paragraphs[0]
            p.paragraph_format.line_spacing = 1.0
            p.paragraph_format.space_after = Pt(2)
            p.paragraph_format.space_before = Pt(2)
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            if header:
                shade(cell._tc.get_or_add_tcPr(), "D9D9D9")
                set_font(p.add_run(text), size=size, bold=True)
            else:
                add_inline(p, text, size=size)

        for i, h in enumerate(headers):
            fill(t.rows[0].cells[i], h, header=True)
        trpr = t.rows[0]._tr.get_or_add_trPr()
        el = OxmlElement("w:tblHeader")
        el.set(qn("w:val"), "true")
        trpr.append(el)
        for row in rows:
            cells = t.add_row().cells
            for i, val in enumerate(row):
                fill(cells[i], val)
        for i, col in enumerate(t.columns):
            col.width = widths[i]
        for row in t.rows:
            for i, cell in enumerate(row.cells):
                cell.width = widths[i]
        spacer = self.doc.add_paragraph()
        spacer.paragraph_format.space_after = Pt(4)
        spacer.paragraph_format.line_spacing = 1.0

    def figure(self, path, caption, width_cm=TEXT_WIDTH_CM):
        self.figure_no += 1
        p = self.doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.keep_with_next = True
        p.add_run().add_picture(str(path), width=Cm(width_cm))
        self.caption(f"Figure {self.figure_no}.", caption, keep_next=False)

    def page_break(self):
        self.doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)

    # ---- front matter
    def title_page(self):
        for line, size, bold, after in TITLE["top"]:
            p = self.para("", align="center", space_after=after)
            set_font(p.add_run(line), size=size, bold=bold)
        for _ in range(3):
            self.para("", space_after=12)
        for line, size, bold, after in TITLE["middle"]:
            p = self.para("", align="center", space_after=after)
            set_font(p.add_run(line), size=size, bold=bold)
        for _ in range(3):
            self.para("", space_after=12)
        for line in TITLE["right"]:
            p = self.para("", space_after=0)
            p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
            set_font(p.add_run(line), size=12)
        for _ in range(3):
            self.para("", space_after=12)
        p = self.para("", align="center")
        set_font(p.add_run(TITLE["place"]), size=12)

    def toc_page(self, entries):
        self.heading("Table of contents", toc=False)
        for level, text in entries:
            p = self.doc.add_paragraph()
            pf = p.paragraph_format
            pf.line_spacing, pf.space_after = 1.15, Pt(3 if level > 1 else 5)
            pf.left_indent = Cm(0.6 * (level - 1))
            pf.alignment = WD_ALIGN_PARAGRAPH.LEFT
            pf.tab_stops.add_tab_stop(Cm(TEXT_WIDTH_CM), WD_TAB_ALIGNMENT.RIGHT, WD_TAB_LEADER.DOTS)
            page = self.pages.get(text, "00")
            set_font(p.add_run(f"{text}\t{page}"), size=12, bold=(level == 1))

    def render_blocks(self, blocks):
        for kind, *args in blocks:
            getattr(self, kind)(*args)


def build(pages, toc_entries, out_docx):
    r = Report(pages)
    r.title_page()
    abstract_pages = pages.get("__total__", "NN")
    counts = pages.get("__counts__", ("N", "N"))
    r.heading("Abstract", toc=True)
    for text in ABSTRACT_EN(abstract_pages, *counts):
        r.para(text)
    r.heading("Annotatsioon", toc=True)
    for text in ABSTRACT_ET(abstract_pages, *counts):
        r.para(text)
    r.heading("List of abbreviations and terms", toc=True)
    t = r.doc.add_table(rows=0, cols=2)
    t.autofit = False
    t.columns[0].width, t.columns[1].width = Cm(3.2), Cm(12.8)
    for abbr, meaning in ABBREVIATIONS:
        cells = t.add_row().cells
        cells[0].width, cells[1].width = Cm(3.2), Cm(12.8)
        for cell, text, bold in ((cells[0], abbr, True), (cells[1], meaning, False)):
            p = cell.paragraphs[0]
            p.paragraph_format.line_spacing = 1.15
            p.paragraph_format.space_after = Pt(3)
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            set_font(p.add_run(text), size=11.5, bold=bold)
    r.toc_page(toc_entries)
    r.render_blocks(BODY)
    r.doc.save(out_docx)
    return r


def to_pdf(docx_path, out_dir):
    soffice = shutil.which("soffice") or shutil.which("libreoffice")
    subprocess.run([soffice, "--headless", "--convert-to", "pdf", "--outdir", str(out_dir), str(docx_path)],
                   check=True, capture_output=True)
    return out_dir / (docx_path.stem + ".pdf")


def heading_pages(pdf, entries):
    text = subprocess.run(["pdftotext", "-layout", str(pdf), "-"], check=True,
                          capture_output=True, text=True).stdout
    page_lines = [[ln.strip() for ln in pg.splitlines()] for pg in text.split("\f")]
    found, start = {}, 0
    for _, heading in entries:            # exact line match; TOC lines carry dots and numbers
        for i in range(start, len(page_lines)):
            if heading in page_lines[i]:
                found[heading] = str(i + 1)
                start = i
                break
        else:
            raise SystemExit(f"heading not found in PDF: {heading!r}")
    total = len([p for p in page_lines if any(p)])
    return found, total


def main():
    work = Path(tempfile.mkdtemp(prefix="sfm-report-"))
    try:
        draft = work / "report.docx"
        r = build({}, [], draft)
        entries = r.toc                                     # discover headings
        build({}, entries, draft)                           # pass 1: TOC with placeholders
        pages, total = heading_pages(to_pdf(draft, work), entries)
        pages["__total__"] = str(total)
        pages["__counts__"] = (str(r.figure_no), str(r.table_no))
        final = DOCS / "report.docx"
        build(pages, entries, final)                        # pass 2: real page numbers
        pdf = to_pdf(final, DOCS)
        check, total2 = heading_pages(pdf, entries)
        if check != {k: v for k, v in pages.items() if not k.startswith("__")} or total2 != total:
            raise SystemExit("page numbers moved between passes; run again")
        print(f"wrote {final} and {pdf}: {total} pages, {r.figure_no} figure(s), {r.table_no} tables")
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
