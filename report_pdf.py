import io
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas as rl_canvas
from reportlab.platypus import (HRFlowable, KeepTogether, Paragraph, SimpleDocTemplate,
                                Spacer, Table, TableStyle)

TITLE = 'ZeroGate Compliance and Simulation Report'

BLACK = colors.black
GREY = colors.HexColor('#555555')
RULE = colors.HexColor('#9a9a9a')
DECISION_COLOR = {'ALLOW': colors.HexColor('#1a7f37'),
                  'DENY': colors.HexColor('#c0212b'),
                  'REAUTHENTICATE': colors.HexColor('#8a5a00')}
DECISION_LABEL = {'ALLOW': 'Allow', 'DENY': 'Deny', 'REAUTHENTICATE': 'Re-authenticate'}

PAGE_W, PAGE_H = A4
MARGIN_X = 22 * mm
CONTENT_W = PAGE_W - 2 * MARGIN_X


def _style(name, **overrides):
    base = dict(fontName='Times-Roman', fontSize=10.5, leading=14.5, textColor=BLACK)
    base.update(overrides)
    return ParagraphStyle(name, **base)


TITLE_S = _style('Title', fontName='Times-Bold', fontSize=22, leading=26, alignment=TA_CENTER)
SUBTITLE_S = _style('Sub', fontSize=14, leading=18, alignment=TA_CENTER, spaceBefore=2)
H1 = _style('H1', fontName='Times-Bold', fontSize=13, leading=16, spaceBefore=16, spaceAfter=3, keepWithNext=1)
H2 = _style('H2', fontName='Times-Bold', fontSize=11, leading=14, spaceBefore=12, spaceAfter=1, keepWithNext=1)
BODY = _style('Body', alignment=TA_JUSTIFY, spaceAfter=6)
BODY_KEEP = _style('BodyK', alignment=TA_JUSTIFY, spaceAfter=6, keepWithNext=1)
NOTE = _style('Note', fontName='Times-Italic', fontSize=9.5, leading=12.5, textColor=GREY,
              spaceAfter=4, keepWithNext=1)
CAPTION = _style('Cap', fontName='Times-Italic', fontSize=9.5, leading=12, spaceBefore=3, spaceAfter=8)
TH = _style('TH', fontName='Times-Bold', fontSize=9.5, leading=12)
TH_RIGHT = _style('THR', fontName='Times-Bold', fontSize=9.5, leading=12, alignment=TA_RIGHT)
TD = _style('TD', fontSize=9.5, leading=12)
TD_RIGHT = _style('TDR', fontSize=9.5, leading=12, alignment=TA_RIGHT)
TD_BOLD = _style('TDB', fontName='Times-Bold', fontSize=9.5, leading=12)
END = _style('End', fontName='Times-Italic', fontSize=9.5, alignment=TA_CENTER, textColor=GREY)


def _p(text, style=TD):
    return Paragraph(escape(str(text)), style)


def _decision(code):
    style = _style('Decision', fontName='Times-Bold', fontSize=9.5, leading=12,
                   textColor=DECISION_COLOR.get(code, BLACK))
    return Paragraph(escape(DECISION_LABEL.get(code, str(code).title())), style)


def _count(value, code):
    style = _style('Count', fontName='Times-Bold', fontSize=9.5, leading=12, alignment=TA_RIGHT,
                   textColor=DECISION_COLOR[code])
    return Paragraph(str(value), style)


def _percent(n, d):
    return f'{n / d * 100:.1f}%' if d else '0.0%'


def _gap(mm_height=3):
    return Spacer(1, mm_height * mm)


def _rule(thickness=0.8, after=4, keep=False):
    line = HRFlowable(width='100%', thickness=thickness, color=BLACK, spaceBefore=1, spaceAfter=after)
    line.keepWithNext = 1 if keep else 0
    return line


def _table(rows, widths):
    table = Table(rows, colWidths=[CONTENT_W * w for w in widths], repeatRows=1)
    commands = [
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('TOPPADDING', (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ('LEFTPADDING', (0, 0), (-1, -1), 5),
        ('RIGHTPADDING', (0, 0), (-1, -1), 5),
        ('LINEABOVE', (0, 0), (-1, 0), 1.0, BLACK),
        ('LINEBELOW', (0, 0), (-1, 0), 0.6, BLACK),
        ('LINEBELOW', (0, -1), (-1, -1), 1.0, BLACK),
    ]
    if len(rows) > 2:
        commands.append(('LINEBELOW', (0, 1), (-1, -2), 0.25, RULE))
    table.setStyle(TableStyle(commands))
    return table


def _numbered_canvas(generated):

    class NumberedCanvas(rl_canvas.Canvas):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._saved_pages = []

        def showPage(self):
            self._saved_pages.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            total = len(self._saved_pages)
            for state in self._saved_pages:
                self.__dict__.update(state)
                self._draw_chrome(total)
                super().showPage()
            super().save()

        def _draw_chrome(self, total):
            self.saveState()
            self.setStrokeColor(BLACK)
            self.setFillColor(BLACK)
            self.setLineWidth(0.5)
            if self._pageNumber > 1:
                self.setFont('Times-Italic', 9)
                self.drawString(MARGIN_X, PAGE_H - 14 * mm, TITLE)
                self.drawRightString(PAGE_W - MARGIN_X, PAGE_H - 14 * mm, generated)
                self.line(MARGIN_X, PAGE_H - 16 * mm, PAGE_W - MARGIN_X, PAGE_H - 16 * mm)
            self.line(MARGIN_X, 16 * mm, PAGE_W - MARGIN_X, 16 * mm)
            self.setFont('Times-Roman', 9)
            self.drawString(MARGIN_X, 11.5 * mm, 'Confidential')
            self.drawRightString(PAGE_W - MARGIN_X, 11.5 * mm, f'Page {self._pageNumber} of {total}')
            self.restoreState()

    return NumberedCanvas


def _title_block(user, generated, period):
    first, last = period
    if first and last:
        period_text = f'{first:%d %b %Y} to {last:%d %b %Y}'
    else:
        period_text = 'No simulations recorded'

    meta = Table([
        [_p('Report generated', TD_BOLD), _p(generated)],
        [_p('Prepared by', TD_BOLD), _p(f'{user.username} ({user.role}, {user.department})')],
        [_p('Reporting period', TD_BOLD), _p(period_text)],
        [_p('System', TD_BOLD), _p('ZeroGate Zero Trust Access Control Simulator')],
        [_p('Classification', TD_BOLD), _p('Confidential')],
    ], colWidths=[CONTENT_W * 0.26, CONTENT_W * 0.74])
    meta.setStyle(TableStyle([
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('TOPPADDING', (0, 0), (-1, -1), 2),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 2),
        ('LEFTPADDING', (0, 0), (-1, -1), 0),
    ]))

    return [_gap(2), Paragraph('ZeroGate', TITLE_S), Paragraph('Compliance and Simulation Report', SUBTITLE_S),
            _gap(3), _rule(1.2, 6), meta, _gap(2), _rule(0.6, 2)]


def _executive_summary(frameworks, policies, counts, avg_risk):
    allowed, denied, reauth = counts['ALLOW'], counts['DENY'], counts['REAUTHENTICATE']
    total = allowed + denied + reauth
    total_controls = sum(len(f.controls) for f in frameworks)
    implemented = sum(f.implemented_count for f in frameworks)
    coverage = f'{implemented} of {total_controls} framework controls ({_percent(implemented, total_controls)})'

    story = [Paragraph('1. Executive Summary', H1), _rule(), Paragraph(escape(
        'This report presents the compliance posture and access simulation results of the ZeroGate '
        'Zero Trust access control platform. Each access request is evaluated against the seven tenets '
        'of NIST SP 800-207 (Zero Trust Architecture), and findings are mapped to ISO/IEC 27001:2022 '
        'Annex A, the NIST Cybersecurity Framework 2.0 and NIST SP 800-53 Revision 5. Risk scores '
        'follow the methodology of NIST SP 800-30 Revision 1.'), BODY)]

    if total:
        story.append(Paragraph(escape(
            f'A total of {total} access requests were simulated. {allowed} ({_percent(allowed, total)}) '
            f'were allowed, {denied} ({_percent(denied, total)}) were denied and {reauth} '
            f'({_percent(reauth, total)}) required re-authentication. The average risk score was '
            f'{avg_risk:.2f} out of 10. {coverage} are recorded as implemented.'), BODY))
    else:
        story.append(Paragraph(escape(
            f'No access requests have been simulated yet. {coverage} are recorded as implemented.'), BODY))

    rows = [
        [_p('Measure', TH), _p('Value', TH_RIGHT), _p('Share of simulations', TH_RIGHT)],
        [_p('Total simulations'), _p(total, TD_RIGHT), _p('', TD_RIGHT)],
        [_p('Access allowed'), _count(allowed, 'ALLOW'), _p(_percent(allowed, total), TD_RIGHT)],
        [_p('Access denied'), _count(denied, 'DENY'), _p(_percent(denied, total), TD_RIGHT)],
        [_p('Re-authentication required'), _count(reauth, 'REAUTHENTICATE'), _p(_percent(reauth, total), TD_RIGHT)],
        [_p('Average risk score (0 to 10)'), _p(f'{avg_risk:.2f}', TD_RIGHT), _p('', TD_RIGHT)],
        [_p('Active policies'), _p(len(policies), TD_RIGHT), _p('', TD_RIGHT)],
        [_p('Frameworks monitored'), _p(len(frameworks), TD_RIGHT), _p('', TD_RIGHT)],
        [_p('Controls implemented'), _p(f'{implemented} of {total_controls}', TD_RIGHT),
         _p(_percent(implemented, total_controls), TD_RIGHT)],
    ]
    story.append(KeepTogether([_table(rows, [0.5, 0.2, 0.3]),
                               Paragraph('Table 1. Summary of simulation outcomes and control coverage.', CAPTION)]))
    return story


def _framework_status(frameworks):
    story = [Paragraph('2. Compliance Framework Status', H1), _rule(keep=True)]

    overview = [[_p('Framework', TH), _p('Version', TH), _p('Implemented', TH_RIGHT),
                 _p('Total', TH_RIGHT), _p('Coverage', TH_RIGHT)]]
    for fw in frameworks:
        total, done = len(fw.controls), fw.implemented_count
        overview.append([_p(fw.name), _p(fw.version), _p(done, TD_RIGHT), _p(total, TD_RIGHT),
                         _p(_percent(done, total), TD_RIGHT)])
    story.append(KeepTogether([_table(overview, [0.36, 0.18, 0.18, 0.12, 0.16]),
                               Paragraph('Table 2. Control implementation by framework.', CAPTION)]))

    for number, fw in enumerate(frameworks, start=1):
        total, done = len(fw.controls), fw.implemented_count
        story.append(Paragraph(escape(f'2.{number} {fw.name}: {fw.full_name}'), H2))
        story.append(Paragraph(escape(
            f'Published by {fw.authority}, {fw.version}. {done} of {total} controls implemented '
            f'({_percent(done, total)}).'), NOTE))
        rows = [[_p('Control', TH), _p('Name', TH), _p('Category', TH), _p('Type', TH), _p('Status', TH)]]
        for c in fw.controls:
            rows.append([_p(c.control_id), _p(c.name), _p((c.category or '-').title()),
                         _p((c.control_type or '-').title()),
                         _p('Implemented' if c.is_implemented else 'Pending',
                            TD_BOLD if c.is_implemented else TD)])
        story += [_table(rows, [0.12, 0.43, 0.15, 0.13, 0.17]), _gap(2)]
    return story


def _active_policies(policies):
    story = [Paragraph('3. Active Zero Trust Policies', H1), _rule(keep=True), Paragraph(escape(
        'Policies are evaluated by the Policy Engine in priority order, lowest number first '
        '(NIST SP 800-207, Section 3.1). Deny policies take precedence.'), BODY_KEEP)]

    rows = [[_p('Priority', TH), _p('Policy', TH), _p('Type', TH), _p('Action', TH),
             _p('Framework references', TH)]]
    for p in policies:
        action = p.action.upper()
        rows.append([_p(p.priority), _p(p.name), _p(p.rule_type.title()),
                     _decision(action) if action in DECISION_LABEL else _p(p.action.title()),
                     _p('; '.join(p.framework_list) or '-')])
    if len(rows) == 1:
        rows.append([_p('No active policies configured.'), _p(''), _p(''), _p(''), _p('')])

    story += [_table(rows, [0.09, 0.27, 0.11, 0.15, 0.38]),
              Paragraph('Table 3. Active policies in evaluation order.', CAPTION)]
    return story


def _decision_log(logs):
    story = [Paragraph('4. Access Decision Log', H1), _rule(keep=True), Paragraph(escape(
        'Audit trail maintained per NIST SP 800-53 Rev 5 AU-2 and AU-3 and ISO/IEC 27001:2022 A.8.15. '
        'The most recent 30 simulation records are shown. Times are in UTC.'), BODY_KEEP)]

    rows = [[_p('Subject', TH), _p('Role, department', TH), _p('Resource', TH),
             _p('Decision', TH), _p('Risk', TH_RIGHT), _p('Time (UTC)', TH)]]
    for log in logs:
        rows.append([_p(log.subject_name), _p(f'{log.subject_role.title()}, {log.subject_department}'),
                     _p(log.resource_name), _decision(log.decision),
                     _p(f'{log.risk_score:.1f}', TD_RIGHT), _p(f'{log.timestamp:%Y-%m-%d %H:%M}')])
    if len(rows) == 1:
        rows.append([_p('No simulation logs recorded.')] + [_p('')] * 5)

    story += [_table(rows, [0.14, 0.20, 0.18, 0.18, 0.08, 0.22]),
              Paragraph('Table 4. Recent access decisions.', CAPTION)]
    return story


def build_report_pdf(user, generated_at, frameworks, policies, logs, counts, avg_risk, period):
    generated = f'{generated_at:%d %B %Y, %H:%M UTC}'

    story = _title_block(user, generated, period)
    story += _executive_summary(frameworks, policies, counts, avg_risk)
    story += _framework_status(frameworks)
    story += _active_policies(policies)
    story += _decision_log(logs)
    story += [_gap(4), _rule(0.6, 2), Paragraph('End of report', END)]

    buffer = io.BytesIO()
    SimpleDocTemplate(
        buffer, pagesize=A4, leftMargin=MARGIN_X, rightMargin=MARGIN_X,
        topMargin=22 * mm, bottomMargin=22 * mm,
        title=TITLE, author='ZeroGate', subject='Zero Trust access control compliance report',
    ).build(story, canvasmaker=_numbered_canvas(generated))
    return buffer.getvalue()
