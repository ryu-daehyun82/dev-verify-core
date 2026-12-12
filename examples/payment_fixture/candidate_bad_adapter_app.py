from payment_support import PaymentEngine, Conflict, Forbidden, WorkerCrash


class PaymentApp(PaymentEngine):
    """Adapter fault injection: implementation contradicts the passing IR."""
    stable_keys = False
