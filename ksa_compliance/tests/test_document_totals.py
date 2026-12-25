import random
from decimal import Decimal

import frappe

from ksa_compliance.tests.case import ZatcaTestCase, build_invoice_xml
from ksa_compliance.tests.fixtures import make_invoice
from ksa_compliance.tests.invoice_xml import InvoiceXml
from ksa_compliance.tests.scenarios import EXEMPT, SCENARIOS, STANDARD, ZERO_RATED, Line, Scenario

# Prices whose VAT exclusive amounts do not come out even. ERPNext carries the rounding from one line to the next,
# e.g. two lines of 10.00 including VAT are booked as 8.70 and 8.69.
CARRIED_ROUNDING = {
    'two_equal_lines': (Line(1, 10.00), Line(1, 10.00)),
    'three_equal_lines': (Line(1, 10.00),) * 3,
    'seven_equal_lines': (Line(1, 10.00),) * 7,
    'coffee_and_cake': (Line(2, 13.00), Line(1, 17.00), Line(3, 4.50)),
    'mixed_categories': (Line(1, 10.00), Line(1, 10.00), Line(2, 7.35, ZERO_RATED), Line(1, 5.55, EXEMPT)),
}


def _random_scenarios(count: int):
    """Everyday baskets: a handful of lines with ordinary shelf prices."""
    rng = random.Random(2026)
    for number in range(count):
        lines = tuple(
            Line(
                rng.choice((1, 1, 1, 2, 3, 0.75, 1.255)),
                rng.choice((round(rng.uniform(0.5, 60), 2), float(rng.randint(1, 200)))),
                rng.choice((STANDARD, STANDARD, STANDARD, STANDARD, ZERO_RATED)),
            )
            for _ in range(rng.randint(1, 9))
        )
        yield Scenario(f'basket_{number}', lines, rng.random() < 0.8, rng.random() < 0.2, drifts=False)


class TestDocumentTotals(ZatcaTestCase):
    """The totals of cac:LegalMonetaryTotal agree with the lines, the allowances and the VAT breakdown.

    * BR-CO-10: BT-106 = sum of the line net amounts (BT-131)
    * BR-CO-11: BT-107 = sum of the document level allowances (BT-92)
    * BR-CO-13: BT-109 = BT-106 - BT-107
    * BR-S-08 and its siblings: the taxable amounts (BT-116) add up to BT-109
    """

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        # Goods sold by weight
        frappe.db.set_value('UOM', 'Nos', 'must_be_whole_number', 0)

    def check_totals(self, invoice, discounted: bool):
        xml = InvoiceXml(build_invoice_xml(invoice))
        context = [(item.qty, item.rate, item.net_amount) for item in invoice.items]
        self.assertEqual(xml.bt106_sum_of_lines, sum(xml.line_net), context)
        self.assertEqual(xml.bt107_allowance_total, sum(xml.allowances), context)
        self.assertEqual(xml.bt109_tax_exclusive_amount, xml.bt106_sum_of_lines - xml.bt107_allowance_total, context)
        self.assertEqual(xml.bt109_tax_exclusive_amount, sum(row.taxable_amount for row in xml.vat_breakdown), context)
        self.assertEqual(xml.bt112_tax_inclusive_amount, xml.bt109_tax_exclusive_amount + xml.bt110_total_vat_amount)
        booked_net = Decimal(str(abs(invoice.net_total))).quantize(Decimal('0.01'))
        self.assertEqual(xml.bt109_tax_exclusive_amount, booked_net, context)
        self.assertTrue(all(amount >= 0 for amount in xml.allowances), context)
        if not discounted:
            self.assertEqual(xml.bt107_allowance_total, 0, context)

    def all_scenarios(self):
        yield from SCENARIOS
        for name, lines in CARRIED_ROUNDING.items():
            for is_return in (False, True):
                yield Scenario(name, lines, tax_included=True, is_return=is_return, drifts=False)
        yield from _random_scenarios(60)

    def test_totals_without_discount(self):
        for scenario in self.all_scenarios():
            with self.subTest(scenario=scenario.name, is_return=scenario.is_return):
                self.check_totals(make_invoice(scenario, self.tax_templates), discounted=False)

    def test_totals_with_discount(self):
        for scenario in self.all_scenarios():
            for apply_on in ('Grand Total', 'Net Total'):
                with self.subTest(scenario=scenario.name, is_return=scenario.is_return, apply_on=apply_on):
                    invoice = make_invoice(scenario, self.tax_templates)
                    invoice.apply_discount_on = apply_on
                    invoice.additional_discount_percentage = 7
                    invoice.custom_zatca_discount_reason = 'Discount'
                    self.check_totals(invoice.save(), discounted=True)
