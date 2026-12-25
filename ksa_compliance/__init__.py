import logging

from frappe.utils.logger import get_logger

logger = get_logger('zatca', max_size=1_000_000)
logger.setLevel(logging.INFO)


__version__ = '0.63.1'


SALES_INVOICE_CODE = '388'
DEBIT_NOTE_CODE = '383'
CREDIT_NOTE_CODE = '381'
PREPAYMENT_INVOICE_CODE = '386'


def has_app_permission() -> bool:
    """The app lives on the desk, so only desk users have it."""
    import frappe

    return frappe.session.user == 'Administrator' or (
        frappe.get_cached_value('User', frappe.session.user, 'user_type') == 'System User'
    )
