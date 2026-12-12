from payment_support import PaymentEngine, Conflict, Forbidden, WorkerCrash


class PaymentApp(PaymentEngine):
    """Known defect D1: each uncertain retry creates a new provider key."""
    stable_keys = False
