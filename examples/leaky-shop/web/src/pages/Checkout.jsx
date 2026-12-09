import { useEffect, useState } from 'react';
import { get, post } from '../lib/api';
import { formatPrice } from '../lib/money';

export default function Checkout() {
  const [products, setProducts] = useState([]);
  useEffect(() => { get('/api/products').then(setProducts); }, []);
  const buy = (p) => post('/api/orders', { product_id: p.id, total: p.price });
  return products.map((p) => (
    <button key={p.id} onClick={() => buy(p)}>Buy {p.name} for {formatPrice(p.price)}</button>
  ));
}
