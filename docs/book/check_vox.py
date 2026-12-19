"""Keep the printed search and agent transcript synchronized with TypeSec."""
from pathlib import Path
import re


book = Path("docs/book/typesec.md").read_text()
source = Path("oxcaml/vox/recall.ml").read_text()
demo = Path("oxcaml/examples/vox_memory/vox_memory.ml").read_text()
search = source[source.index("let decide ceiling r ="):]
outputs = re.findall(r'(?m)^  print_endline "([^"\\]+)";?$', demo)
if len(outputs) != 5:
    raise SystemExit("Review the output of the Vox agent before publishing")
for language, text in (("ocaml", search), ("text", "\n".join(outputs))):
    if book.count(f"```{language}\n{text.rstrip()}\n```") != 1:
        raise SystemExit(f"Update the {language} block in the Vox chapter")
print("Checked the TypeSec search and the Vox transcript")
