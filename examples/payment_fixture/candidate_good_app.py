from payment_support import PaymentEngine, Conflict, Forbidden, WorkerCrash


class PaymentApp(PaymentEngine):
    """Preserves the logical provider key through timeout and reconciliation."""
    stable_keys = True
