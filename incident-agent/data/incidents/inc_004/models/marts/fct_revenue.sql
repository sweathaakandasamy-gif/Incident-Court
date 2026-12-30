-- daily revenue per order
select
    order_id,
    date(paid_at) as paid_date,
    sum(net_amt) as revenue
from {{ ref('stg_payments') }}
group by 1, 2
