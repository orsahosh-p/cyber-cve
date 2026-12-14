import io
import math
import unicodedata
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether, ListFlowable, ListItem, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
)

BLACK = colors.HexColor("#0a0a0a")
GREY = colors.HexColor("#6b6b6b")
LIGHT = colors.HexColor("#e6e6e6")
PALE = colors.HexColor("#f4f4f4")

ASCII = {"≤": "<=", "≥": ">=", "–": "-", "—": "-", "“": '"', "”": '"', "‘": "'", "’": "'", "…": "...", "→": "->", "•": "-"}

METRICS = {
    "attack_vector": ("Attack vector", {
        "NETWORK": "Exploitable remotely over the network, the attacker needs no access to the target.",
        "ADJACENT_NETWORK": "The attacker must be on the same local network, Wi-Fi or Bluetooth range.",
        "LOCAL": "The attacker needs local access, or a victim has to open a crafted file.",
        "PHYSICAL": "The attacker needs physical access to the device.",
    }),
    "attack_complexity": ("Attack complexity", {
        "LOW": "No special conditions: the attack works whenever the attacker tries it.",
        "HIGH": "Success depends on conditions the attacker does not control, such as a race or a specific configuration.",
    }),
    "privileges_required": ("Privileges required", {
        "NONE": "No account is needed to exploit it.",
        "LOW": "A regular, low-privileged account is enough.",
        "HIGH": "Administrative privileges are needed.",
    }),
    "user_interaction": ("User interaction", {
        "NONE": "The attack succeeds without any action from a user.",
        "REQUIRED": "A user has to do something, for example open a link, a page or a file.",
    }),
    "scope": ("Scope", {
        "UNCHANGED": "The impact stays within the vulnerable component.",
        "CHANGED": "The impact reaches other components, for example the victim's browser or the host of a VM.",
    }),
    "confidentiality_impact": ("Confidentiality", {
        "NONE": "No data is disclosed.",
        "LOW": "Some data can be read, without control over what.",
        "HIGH": "All data the component can access may be disclosed.",
    }),
    "integrity_impact": ("Integrity", {
        "NONE": "Data cannot be modified.",
        "LOW": "Some data can be modified, with limited control.",
        "HIGH": "The attacker can modify any data the component handles.",
    }),
    "availability_impact": ("Availability", {
        "NONE": "The service keeps working.",
        "LOW": "Performance is reduced or the service is interrupted in part.",
        "HIGH": "The service can be made completely unavailable.",
    }),
}

PRIORITY = {
    "Critical": ("Immediate", "Patch or mitigate within 24-72 hours. Treat as an incident if the product is exposed to the internet."),
    "High": ("Urgent", "Patch within 7 days. Apply a temporary mitigation if a fix is not available yet."),
    "Medium": ("Planned", "Patch within 30 days as part of the regular update cycle."),
    "Low": ("Routine", "Patch with the next scheduled maintenance."),
    "None": ("Informational", "No direct security impact was identified."),
}

WEIGHTS = {
    "attack_vector": {"NETWORK": 0.85, "ADJACENT_NETWORK": 0.62, "LOCAL": 0.55, "PHYSICAL": 0.2},
    "attack_complexity": {"LOW": 0.77, "HIGH": 0.44},
    "privileges_required": {"UNCHANGED": {"NONE": 0.85, "LOW": 0.62, "HIGH": 0.27},
                            "CHANGED": {"NONE": 0.85, "LOW": 0.68, "HIGH": 0.5}},
    "user_interaction": {"NONE": 0.85, "REQUIRED": 0.62},
    "impact": {"NONE": 0.0, "LOW": 0.22, "HIGH": 0.56},
}
# Results made before attack complexity and scope were extracted are scored with the usual values.
DEFAULTS = {"attack_complexity": "LOW", "scope": "UNCHANGED"}

SHORT = {"NETWORK": "N", "ADJACENT_NETWORK": "A", "LOCAL": "L", "PHYSICAL": "P", "NONE": "N", "LOW": "L", "HIGH": "H",
         "REQUIRED": "R", "UNCHANGED": "U", "CHANGED": "C"}
CODES = [("AV", "attack_vector"), ("AC", "attack_complexity"), ("PR", "privileges_required"),
         ("UI", "user_interaction"), ("S", "scope"), ("C", "confidentiality_impact"), ("I", "integrity_impact"),
         ("A", "availability_impact")]


def latin(text) -> str:
    text = "".join(ASCII.get(ch, ch) for ch in str(text if text is not None else ""))
    text = unicodedata.normalize("NFKD", text)
    return text.encode("latin-1", "ignore").decode("latin-1")


def para(text, style) -> Paragraph:
    return Paragraph(escape(latin(text)), style)


def round_up(value: float) -> float:
    return math.ceil(round(value * 100000) / 10000) / 10


def assumed(result: dict) -> list[str]:
    """Metrics missing from the result, scored with their usual value."""
    return [field for field in DEFAULTS if not result.get(field)]


def cvss(result: dict) -> tuple[float, str] | None:
    """CVSS v3.1 base score and severity."""
    scope = result.get("scope") or DEFAULTS["scope"]
    try:
        av = WEIGHTS["attack_vector"][result["attack_vector"]]
        ac = WEIGHTS["attack_complexity"][result.get("attack_complexity") or DEFAULTS["attack_complexity"]]
        pr = WEIGHTS["privileges_required"][scope][result["privileges_required"]]
        ui = WEIGHTS["user_interaction"][result["user_interaction"]]
        c, i, a = (WEIGHTS["impact"][result[f]] for f in ("confidentiality_impact", "integrity_impact", "availability_impact"))
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    exploitability = 8.22 * av * ac * pr * ui
    if scope == "CHANGED":
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        total = 1.08 * (impact + exploitability)
    else:
        impact = 6.42 * iss
        total = impact + exploitability
    score = 0.0 if impact <= 0 else round_up(min(total, 10))
    severity = "None" if score == 0 else "Low" if score < 4 else "Medium" if score < 7 else "High" if score < 9 else "Critical"
    return score, severity


def vector(result: dict) -> str:
    return "/".join(f"{code}:{SHORT.get(result.get(field), '?')}" for code, field in CODES)


def products_text(products: list[dict]) -> str:
    names = [f"{p['product'].replace('_', ' ')} by {p['vendor'].replace('_', ' ')}" for p in products[:3]]
    return ", ".join(names) if names else "the described product"


def summary(result: dict, score) -> str:
    where = {
        "NETWORK": "A remote attacker", "ADJACENT_NETWORK": "An attacker on the same network",
        "LOCAL": "A local attacker", "PHYSICAL": "An attacker with physical access",
    }.get(result.get("attack_vector"), "An attacker")
    who = {"NONE": "without an account", "LOW": "with a regular account", "HIGH": "with administrative rights"}.get(
        result.get("privileges_required"), "")
    victim = " if a user is tricked into an action" if result.get("user_interaction") == "REQUIRED" else ""

    effects = []
    if result.get("confidentiality_impact") in ("LOW", "HIGH"):
        effects.append("read data")
    if result.get("integrity_impact") in ("LOW", "HIGH"):
        effects.append("modify data")
    if result.get("availability_impact") in ("LOW", "HIGH"):
        effects.append("disrupt the service")
    effect = ", ".join(effects[:-1]) + (" and " if len(effects) > 1 else "") + effects[-1] if effects else "affect the system"

    text = f"{where} {who}{victim} could {effect} in {products_text(result.get('products', []))}."
    if result.get("attack_complexity") == "HIGH":
        text += " Exploitation depends on conditions the attacker does not fully control."
    if result.get("scope") == "CHANGED":
        text += " The impact reaches beyond the vulnerable component."
    if score:
        text += f" The estimated CVSS 3.1 base score is {score[0]:.1f} ({score[1]})."
    return text


def styles() -> dict:
    base = ParagraphStyle("base", fontName="Helvetica", fontSize=9.5, leading=13.5, textColor=BLACK)
    return {
        "base": base,
        "muted": ParagraphStyle("muted", parent=base, textColor=GREY, fontSize=8.5, leading=12),
        "small": ParagraphStyle("small", parent=base, fontSize=8, leading=11, textColor=GREY),
        "h1": ParagraphStyle("h1", parent=base, fontName="Helvetica-Bold", fontSize=20, leading=24),
        "h2": ParagraphStyle("h2", parent=base, fontName="Helvetica-Bold", fontSize=11, leading=14, spaceBefore=14,
                             spaceAfter=6),
        "mono": ParagraphStyle("mono", parent=base, fontName="Courier-Bold", fontSize=13, leading=16),
        "cell": ParagraphStyle("cell", parent=base, fontSize=8.5, leading=11.5),
        "cellb": ParagraphStyle("cellb", parent=base, fontName="Helvetica-Bold", fontSize=8.5, leading=11.5),
        "score": ParagraphStyle("score", parent=base, fontName="Helvetica-Bold", fontSize=26, leading=28,
                                textColor=colors.white, alignment=TA_CENTER),
        "sev": ParagraphStyle("sev", parent=base, fontName="Helvetica-Bold", fontSize=8, leading=10,
                              textColor=colors.white, alignment=TA_CENTER),
        "quote": ParagraphStyle("quote", parent=base, fontName="Helvetica-Oblique", fontSize=9, leading=13),
    }


def table(rows, widths, header=True) -> Table:
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    commands = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, LIGHT),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
    ]
    if header:
        commands += [("LINEBELOW", (0, 0), (-1, 0), 0.8, BLACK)]
    t.setStyle(TableStyle(commands))
    return t


class ReportService:

    def __init__(self, knowledge):
        self.knowledge = knowledge

    def build(self, description: str, result: dict, username: str, model: str, report_id: str) -> bytes:
        s = styles()
        now = datetime.now(timezone.utc)
        score = cvss(result)
        context = result.get("context") or {}
        fields = context.get("fields") or {}
        story = []

        story.append(self._header(s, report_id, now, username, model, score, result, context))
        story.append(Spacer(1, 10))
        story.append(para(summary(result, score), s["base"]))

        story.append(para("Description", s["h2"]))
        quote = Table([[para(description, s["quote"])]], colWidths=[170 * mm])
        quote.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), PALE), ("LEFTPADDING", (0, 0), (-1, -1), 10),
                                   ("RIGHTPADDING", (0, 0), (-1, -1), 10), ("TOPPADDING", (0, 0), (-1, -1), 8),
                                   ("BOTTOMPADDING", (0, 0), (-1, -1), 8), ("LINEBEFORE", (0, 0), (0, -1), 2, BLACK)]))
        story.append(quote)

        rows = [[para(h, s["cellb"]) for h in ("Metric", "Value", "What it means", "Agreement")]]
        for field, (title, meanings) in METRICS.items():
            value = result.get(field)
            info = fields.get(field) or {}
            agree = f"{info['agree']}/{info['of']} similar" if info.get("of") else "-"
            flag = " (check)" if field in (context.get("review") or []) else ""
            rows.append([para(title, s["cellb"]), para((value or "unknown").replace("_", " ").title() + flag, s["cell"]),
                         para(meanings.get(value, "Not determined."), s["cell"]), para(agree, s["cell"])])
        story.append(KeepTogether([para("Exploitability and impact", s["h2"]), table(rows, [36 * mm, 28 * mm, 80 * mm, 26 * mm])]))

        story += self._weakness(s, result)
        story += self._products(s, result)
        story += self._actions(s, result, score)

        review = context.get("review") or []
        checks = [f"{METRICS[f][0]}: similar CVEs disagree, confirm the value against the vendor advisory."
                  for f in review if f in METRICS]
        checks.append("Affected versions: confirm the last vulnerable version with the vendor advisory.")
        if not result.get("products"):
            checks.append("No product was recognised in the description.")
        story.append(KeepTogether([para("Check by hand", s["h2"]), self._bullets(checks, s["base"])]))

        similar = [c for c in context.get("similar") or [] if c.get("cve_id")]
        if similar:
            rows = [[para(h, s["cellb"]) for h in ("CVE", "Similarity", "CWE", "Link")]]
            for c in similar:
                link = f"https://nvd.nist.gov/vuln/detail/{c['cve_id']}"
                rows.append([para(c["cve_id"], s["cellb"]), para(f"{round(c.get('similarity', 0) * 100)}%", s["cell"]),
                             para(", ".join(c.get("cwe", [])), s["cell"]),
                             Paragraph(f'<link href="{link}" color="#0a0a0a"><u>{escape(link)}</u></link>', s["cell"])])
            story.append(KeepTogether([para("Similar known vulnerabilities", s["h2"]), table(rows, [32 * mm, 22 * mm, 30 * mm, 86 * mm])]))

        story.append(KeepTogether([para("Method and limits", s["h2"]), para(
            f"Generated automatically by cyber/cve with the local model {model}. The description is compared with known NVD "
            "records; CVSS metrics agreed on by at least 7 of the 10 most similar records are taken from them, the rest "
            f"come from the model. {self._assumption(result)}Weakness details and mitigations come from the MITRE CWE catalogue. Treat this report as a first assessment "
            "and confirm it against the vendor advisory and the official NVD record.", s["muted"])]))

        buffer = io.BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=20 * mm, rightMargin=20 * mm, topMargin=16 * mm,
                                bottomMargin=18 * mm, title=f"Vulnerability report {report_id}", author="cyber/cve",
                                subject="Automated vulnerability assessment")
        footer = f"cyber/cve  -  report {report_id}  -  {now:%Y-%m-%d %H:%M} UTC"

        def decorate(canvas, document):
            canvas.saveState()
            canvas.setFont("Helvetica", 7.5)
            canvas.setFillColor(GREY)
            canvas.drawString(20 * mm, 10 * mm, footer)
            canvas.drawRightString(A4[0] - 20 * mm, 10 * mm, f"page {document.page}")
            canvas.restoreState()

        doc.build(story, onFirstPage=decorate, onLaterPages=decorate)
        return buffer.getvalue()

    @staticmethod
    def _assumption(result: dict) -> str:
        missing = assumed(result)
        if not missing:
            return ""
        names = " and ".join(f"{METRICS[f][0].lower()} {DEFAULTS[f].title()}" for f in missing)
        return f"The score assumes {names}, which the result does not give. "

    def _header(self, s, report_id, now, username, model, score, result, context):
        band = Table([[Paragraph('<font color="white"><b>&gt;_ cyber/cve</b></font>', s["mono"]),
                       Paragraph('<font color="white">VULNERABILITY REPORT</font>',
                                 ParagraphStyle("r", parent=s["small"], alignment=2, textColor=colors.white))]],
                     colWidths=[85 * mm, 85 * mm])
        band.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), BLACK), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                                  ("TOPPADDING", (0, 0), (-1, -1), 9), ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
                                  ("LEFTPADDING", (0, 0), (-1, -1), 10), ("RIGHTPADDING", (0, 0), (-1, -1), 10)]))

        value, severity = score if score else (None, "Unknown")
        box = Table([[para(f"{value:.1f}" if value is not None else "-", s["score"])], [para(severity.upper(), s["sev"])]],
                    colWidths=[34 * mm], rowHeights=[16 * mm, 6 * mm])
        box.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), BLACK), ("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))

        cwes = ", ".join(result.get("cwe") or []) or "-"
        confidence = context.get("confidence")
        meta = [
            para("Assessment", s["h1"]),
            Spacer(1, 4),
            para(vector(result), s["mono"]),
            Spacer(1, 4),
            para(f"{cwes}   -   confidence {round(confidence * 100)}%" if confidence is not None else cwes, s["base"]),
            Spacer(1, 4),
            para(f"Report {report_id}  -  {now:%d %b %Y, %H:%M} UTC  -  {username}  -  {model}", s["small"]),
        ]
        head = Table([[box, meta]], colWidths=[40 * mm, 130 * mm])
        head.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0)]))
        return KeepTogether([band, Spacer(1, 12), head])

    def _weakness(self, s, result) -> list:
        out = [para("Weakness", s["h2"])]
        for cwe in result.get("cwe") or []:
            name = self.knowledge.cwe_names.get(cwe, "")
            detail = self.knowledge.cwe_details.get(cwe, {})
            number = cwe.split("-")[-1]
            link = f"https://cwe.mitre.org/data/definitions/{number}.html"
            out.append(Paragraph(f'<b>{escape(cwe)}</b>  {escape(latin(name))}  '
                                 f'<link href="{link}" color="#6b6b6b">({escape(link)})</link>', s["base"]))
            if detail.get("description"):
                out += [Spacer(1, 4), para(detail["description"], s["base"])]
            if detail.get("impacts"):
                out += [Spacer(1, 6), para("Typical consequences", s["cellb"]), self._bullets(detail["impacts"], s["cell"])]
            if detail.get("mitigations"):
                out += [Spacer(1, 6), para("How to prevent it", s["cellb"]),
                        self._bullets([f"{m['text']}" + (f" ({m['phase']})" if m.get("phase") else "")
                                       for m in detail["mitigations"]], s["cell"])]
            out.append(Spacer(1, 6))
        if len(out) == 1:
            out.append(para("No weakness was determined.", s["muted"]))
        return out

    def _products(self, s, result) -> list:
        out = [para("Affected products", s["h2"])]
        products = result.get("products") or []
        if not products:
            return out + [para("No product was recognised in the description.", s["muted"])]
        rows = [[para(h, s["cellb"]) for h in ("Vendor", "Product", "Affected versions", "Action")]]
        for p in products:
            version = p.get("version_end")
            rows.append([para(p["vendor"], s["cell"]), para(p["product"], s["cellb"]),
                         para(f"up to {version}" if version else "all known versions", s["cell"]),
                         para(f"Upgrade to a release newer than {version}." if version
                              else "Check the vendor advisory for a fixed release.", s["cell"])])
        return [KeepTogether(out + [table(rows, [36 * mm, 46 * mm, 34 * mm, 54 * mm])])]

    def _actions(self, s, result, score) -> list:
        severity = score[1] if score else "Medium"
        level, timeline = PRIORITY.get(severity, PRIORITY["Medium"])
        actions = [f"Priority: {level}. {timeline}"]
        products = result.get("products") or []
        if products:
            actions.append("Inventory where " + products_text(products) + " is used and apply the vendor fix.")
        if result.get("attack_vector") == "NETWORK":
            actions.append("Until patched, limit network exposure: restrict access with a firewall or VPN, or put a web "
                           "application firewall in front of the service.")
        elif result.get("attack_vector") in ("LOCAL", "PHYSICAL"):
            actions.append("Until patched, limit who can log in to or physically reach affected systems.")
        if result.get("privileges_required") == "NONE":
            actions.append("No account is needed: prioritise internet-facing instances first.")
        if result.get("user_interaction") == "REQUIRED":
            actions.append("Warn users about suspicious links and files; the attack depends on their action.")
        if result.get("availability_impact") == "HIGH":
            actions.append("Monitor the service for crashes and unusual restarts.")
        if result.get("confidentiality_impact") == "HIGH" or result.get("integrity_impact") == "HIGH":
            actions.append("After patching, review logs for signs of past exploitation and rotate exposed credentials.")
        return [KeepTogether([para("Recommended actions", s["h2"]), self._bullets(actions, s["base"])])]

    @staticmethod
    def _bullets(items, style) -> ListFlowable:
        return ListFlowable([ListItem(para(item, style), leftIndent=10) for item in items], bulletType="bullet",
                            start="-", leftIndent=10, bulletFontSize=8)
