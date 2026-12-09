import { useEffect, useState } from 'react';
import { get } from '../lib/api';
import { formatPrice } from '../lib/money';

export default function Orders() {
  const [orders, setOrders] = useState([]);
  useEffect(() => { get('/api/orders').then(setOrders); }, []);
  return orders.map((o) => <div key={o.id}>#{o.id} {formatPrice(o.total)}</div>);
}
