"""把 docs/使用手册.md 转成 DOCX（python-docx）。

支持：标题、段落、无序/有序列表、表格、代码块、图片、引用、分隔线。
"""
import os
import re

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = r"D:\agent开发"
SRC = os.path.join(ROOT, "docs", "使用手册.md")
DST = os.path.join(ROOT, "docs", "SecAgent-使用手册.docx")
TITLE = "SecAgent 使用手册"
SUBTITLE = "自然语言驱动的内网运维控制台"
VERSION_LINE = "版本 1.0 · 2026-12\nhttps://github.com/ewstaglia/CybersecurityAgent"

BODY_FONT = "微软雅黑"
HEAD_FONT = "微软雅黑"
MONO_FONT = "Consolas"


def set_font(run, name, size=None, bold=None, color=None, mono=False):
    run.font.name = name
    rpr = run._element.get_or_add_rPr()
    rfonts = rpr.find(qn("w:rFonts"))
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.append(rfonts)
    rfonts.set(qn("w:eastAsia"), name)
    rfonts.set(qn("w:ascii"), name)
    rfonts.set(qn("w:hAnsi"), name)
    if size:
        run.font.size = Pt(size)
    if bold is not None:
        run.font.bold = bold
    if color:
        run.font.color.rgb = RGBColor(*color)


def shade(cell_or_par, hex_color):
    el = cell_or_par._element
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_color)
    el.append(shd)


def add_inline(par, text, size=10.5):
    """处理 **粗体**、`代码`、[文字](链接)。"""
    tokens = re.split(r"(\*\*.+?\*\*|`[^`]+`|\[[^\]]+\]\([^)]+\))", text)
    for tok in tokens:
        if not tok:
            continue
        if tok.startswith("**") and tok.endswith("**") and len(tok) > 4:
            r = par.add_run(tok[2:-2])
            set_font(r, BODY_FONT, size=size, bold=True)
        elif tok.startswith("`") and tok.endswith("`") and len(tok) > 2:
            r = par.add_run(tok[1:-1])
            set_font(r, MONO_FONT, size=size - 0.5)
            r.font.color.rgb = RGBColor(0xB0, 0x30, 0x60)
        elif tok.startswith("[") and "](" in tok:
            m = re.match(r"\[([^\]]+)\]\(([^)]+)\)", tok)
            r = par.add_run(m.group(1))
            set_font(r, BODY_FONT, size=size)
            r.font.color.rgb = RGBColor(0x1F, 0x6F, 0xEB)
        else:
            r = par.add_run(tok)
            set_font(r, BODY_FONT, size=size)


def add_code_block(doc, lines):
    for line in lines:
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(0)
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.left_indent = Cm(0.6)
        r = p.add_run(line if line else " ")
        set_font(r, MONO_FONT, size=9)
        shade(p, "F4F5F7")
    doc.add_paragraph().paragraph_format.space_after = Pt(2)


def add_table(doc, rows):
    header, body = rows[0], rows[1:]
    table = doc.add_table(rows=1, cols=len(header))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = True
    hdr = table.rows[0].cells
    for i, text in enumerate(header):
        hdr[i].text = ""
        par = hdr[i].paragraphs[0]
        add_inline(par, text, size=9)
        for r in par.runs:
            r.font.bold = True
        shade(hdr[i], "EEF1F5")
    for row in body:
        cells = table.add_row().cells
        for i, text in enumerate(row[: len(header)]):
            cells[i].text = ""
            add_inline(cells[i].paragraphs[0], text, size=9)
    for idx, row in enumerate(table.rows):
        trPr = row._tr.get_or_add_trPr()
        cant = OxmlElement("w:cantSplit")
        cant.set(qn("w:val"), "true")
        trPr.append(cant)
        if idx == 0:
            th = OxmlElement("w:tblHeader")
            th.set(qn("w:val"), "true")
            trPr.append(th)
    doc.add_paragraph().paragraph_format.space_after = Pt(2)


def is_sep(line):
    s = line.strip()
    return bool(re.fullmatch(r"\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)+\|?", s))


def split_row(line):
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    return [c.strip() for c in s.split("|")]


def build():
    lines = open(SRC, encoding="utf-8").read().splitlines()
    doc = Document()

    # 页面：A4，2cm 边距
    sec = doc.sections[0]
    sec.page_width, sec.page_height = Cm(21), Cm(29.7)
    sec.left_margin = sec.right_margin = Cm(2.0)
    sec.top_margin = sec.bottom_margin = Cm(2.2)

    normal = doc.styles["Normal"]
    normal.font.name = BODY_FONT
    normal.font.size = Pt(10)
    normal.element.rPr.rFonts.set(qn("w:eastAsia"), BODY_FONT)
    normal.paragraph_format.line_spacing = 1.5
    normal.paragraph_format.space_after = Pt(4)

    # 封面
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(120)
    r = p.add_run(TITLE)
    set_font(r, HEAD_FONT, size=30, bold=True)

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run(SUBTITLE)
    set_font(r, HEAD_FONT, size=13, color=(0x66, 0x66, 0x66))

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(40)
    r = p.add_run(VERSION_LINE)
    set_font(r, BODY_FONT, size=10, color=(0x88, 0x88, 0x88))

    doc.add_page_break()

    i = 0
    n = len(lines)
    in_code = False
    code_lines = []
    while i < n:
        line = lines[i]
        stripped = line.strip()

        if stripped.startswith("```"):
            if in_code:
                add_code_block(doc, code_lines)
                code_lines = []
                in_code = False
            else:
                in_code = True
            i += 1
            continue
        if in_code:
            code_lines.append(line)
            i += 1
            continue

        if not stripped:
            i += 1
            continue

        # 分隔线
        if re.fullmatch(r"-{3,}", stripped):
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(2)
            p.paragraph_format.space_after = Pt(6)
            pPr = p._element.get_or_add_pPr()
            pbdr = OxmlElement("w:pBdr")
            bottom = OxmlElement("w:bottom")
            bottom.set(qn("w:val"), "single")
            bottom.set(qn("w:sz"), "6")
            bottom.set(qn("w:space"), "1")
            bottom.set(qn("w:color"), "DDDDDD")
            pbdr.append(bottom)
            pPr.append(pbdr)
            i += 1
            continue

        # 图片
        m = re.fullmatch(r"!\[([^\]]*)\]\(([^)]+)\)", stripped)
        if m:
            path = os.path.join(os.path.dirname(SRC), m.group(2))
            if os.path.exists(path):
                p = doc.add_paragraph()
                p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                p.paragraph_format.space_before = Pt(6)
                run = p.add_run()
                run.add_picture(path, width=Cm(15.2))
                cap = doc.add_paragraph()
                cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
                rc = cap.add_run(m.group(1))
                set_font(rc, BODY_FONT, size=9, color=(0x77, 0x77, 0x77))
            i += 1
            continue

        # 标题
        m = re.match(r"^(#{1,4})\s+(.*)$", stripped)
        if m:
            level = len(m.group(1))
            text = re.sub(r"[*`]", "", m.group(2))
            h = doc.add_heading(level=min(level, 4))
            h.paragraph_format.space_before = Pt(14 if level <= 2 else 10)
            h.paragraph_format.space_after = Pt(6)
            r = h.add_run(text)
            set_font(r, HEAD_FONT, size={1: 20, 2: 16, 3: 13.5, 4: 11.5}[min(level, 4)],
                     bold=True, color=(0x1A, 0x1A, 0x1A))
            i += 1
            continue

        # 表格
        if stripped.startswith("|") and i + 1 < n and is_sep(lines[i + 1]):
            header = split_row(stripped)
            rows = [header]
            i += 2
            while i < n and lines[i].strip().startswith("|"):
                rows.append(split_row(lines[i]))
                i += 1
            add_table(doc, rows)
            continue

        # 引用
        if stripped.startswith(">"):
            text = stripped.lstrip(">").strip()
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Cm(0.6)
            p.paragraph_format.space_before = Pt(2)
            p.paragraph_format.space_after = Pt(2)
            add_inline(p, text, size=10)
            for r in p.runs:
                r.font.color.rgb = RGBColor(0x66, 0x66, 0x66)
            i += 1
            continue

        # 列表
        m = re.match(r"^[-*]\s+(.*)$", stripped)
        if m:
            p = doc.add_paragraph(style="List Bullet")
            p.paragraph_format.left_indent = Cm(0.75)
            p.paragraph_format.first_line_indent = Cm(-0.4)
            add_inline(p, m.group(1))
            i += 1
            continue
        m = re.match(r"^(\d+)[.)]\s+(.*)$", stripped)
        if m:
            num = int(m.group(1))
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Cm(0.9)
            p.paragraph_format.first_line_indent = Cm(-0.55)
            p.paragraph_format.space_after = Pt(3)
            r = p.add_run(f"{num}. ")
            set_font(r, BODY_FONT, size=10.5)
            add_inline(p, m.group(2))
            i += 1
            continue

        # 普通段落
        p = doc.add_paragraph()
        p.paragraph_format.first_line_indent = Cm(0)
        add_inline(p, stripped)
        i += 1

    # 页脚页码
    footer = doc.sections[0].footer
    fp = footer.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = fp.add_run()
    fld = OxmlElement("w:fldSimple")
    fld.set(qn("w:instr"), "PAGE")
    run._element.append(fld)

    doc.save(DST)
    print("saved", DST)


if __name__ == "__main__":
    import sys
    args = sys.argv[1:]
    if len(args) >= 2:
        SRC = args[0]
        DST = args[1]
    if len(args) >= 3:
        TITLE = args[2]
    if len(args) >= 4:
        SUBTITLE = args[3]
    if len(args) >= 5:
        VERSION_LINE = args[4].replace("\\n", "\n")
    if not os.path.isabs(SRC):
        SRC = os.path.join(ROOT, SRC)
    if not os.path.exists(SRC):
        raise SystemExit(f"找不到源文件：{SRC}")
    if not os.path.isabs(DST):
        DST = os.path.join(ROOT, DST)
    print("src:", SRC)
    print("dst:", DST)
    build()
