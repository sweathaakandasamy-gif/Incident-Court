select
    payment_id,
    order_id,
    paid_at,
    amount_gross - fees as net_amount
from raw.payments
