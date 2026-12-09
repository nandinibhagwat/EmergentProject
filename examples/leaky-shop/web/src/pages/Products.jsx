import { useEffect, useState } from 'react';
import { get } from '../lib/api';
import { formatPrice } from '../lib/money';

export default function Products() {
  const [items, setItems] = useState([]);
  useEffect(() => { get('/api/products').then(setItems); }, []);
  return (
    <ul>
      {items.map((p) => (
        <li key={p.id}>
          <b>{p.name}</b> {formatPrice(p.price)}
          <div dangerouslySetInnerHTML={{ __html: p.description }} />
        </li>
      ))}
    </ul>
  );
}
