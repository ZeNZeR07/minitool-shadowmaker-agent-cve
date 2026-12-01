import re
import markdown
from weasyprint import HTML

SRC = "/mnt/user-data/uploads/minitool-shadowmaker-cve/MiniTool-ShadowMaker-Agent-advisory.md"
OUT = "/mnt/user-data/outputs/MiniTool-ShadowMaker-Agent-advisory.pdf"

md = open(SRC, encoding="utf-8").read()
body = markdown.markdown(md, extensions=["tables", "fenced_code", "toc", "sane_lists"])

# drop table header rows whose cells are all empty (the metadata table uses "| | |")
body = re.sub(r"<thead>\s*<tr>(?:\s*<th[^>]*>\s*</th>)+\s*</tr>\s*</thead>", "", body)

css = """
@page {
  size: A4; margin: 22mm 20mm 20mm 20mm;
  @bottom-center { content: counter(page) " / " counter(pages);
                   font-size: 8pt; color: #666; }
}
* { box-sizing: border-box; }
body { font-family: 'DejaVu Serif', Georgia, serif;
       font-size: 10pt; line-height: 1.55; color: #111; }

h1 { font-family: 'DejaVu Sans', Helvetica, sans-serif;
     font-size: 16pt; font-weight: 700; letter-spacing: -0.2pt;
     margin: 0 0 2mm; padding-bottom: 2mm; border-bottom: 0.6pt solid #111; }
h1 + p { font-family: 'DejaVu Sans', Helvetica, sans-serif;
         font-size: 10.5pt; color: #333; margin: 0 0 6mm; }
h2 { font-family: 'DejaVu Sans', Helvetica, sans-serif;
     font-size: 11.5pt; font-weight: 700; color: #111;
     margin: 9mm 0 2.5mm; padding-bottom: 1.2mm; border-bottom: 0.4pt solid #ccc;
     page-break-after: avoid; }
h3 { font-family: 'DejaVu Sans', Helvetica, sans-serif;
     font-size: 10pt; font-weight: 700; color: #111;
     margin: 5mm 0 1.5mm; page-break-after: avoid; }
p, li { margin: 1.6mm 0; orphans: 2; widows: 2; }
ul, ol { margin: 2mm 0 2mm 5mm; padding: 0; }
li { padding-left: 1mm; }
strong { font-weight: 700; }
em { font-style: italic; }

code { font-family: 'DejaVu Sans Mono', monospace; font-size: 8.4pt;
       background: #f4f4f4; padding: 0.3mm 1mm; }
pre { background: #fafafa; border: 0.4pt solid #ddd; padding: 2.5mm 3mm;
      margin: 2.5mm 0; white-space: pre-wrap; overflow-wrap: anywhere;
      page-break-inside: avoid; }
pre code { background: none; padding: 0; font-size: 8.2pt; line-height: 1.4; }

table { border-collapse: collapse; width: 100%; margin: 3mm 0;
        font-family: 'DejaVu Sans', Helvetica, sans-serif; font-size: 8.8pt;
        page-break-inside: avoid; }
th, td { border: 0.4pt solid #bbb; padding: 1.6mm 2.2mm;
         text-align: left; vertical-align: top; }
th { background: #f2f2f2; font-weight: 700; }

hr { border: none; border-top: 0.4pt solid #ddd; margin: 6mm 0; }

blockquote { margin: 3mm 0; padding: 2mm 0 2mm 4mm;
             border-left: 1.2pt solid #999; color: #333;
             page-break-inside: avoid; }
blockquote p { margin: 1mm 0; }

a { color: #111; text-decoration: underline; }
"""

html = f"<html><head><meta charset='utf-8'><style>{css}</style></head><body>{body}</body></html>"
HTML(string=html).write_pdf(OUT)
print("PDF written:", OUT)
