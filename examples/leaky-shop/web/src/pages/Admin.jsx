import { useEffect, useState } from 'react';
import { get } from '../lib/api';

export default function Admin() {
  const [users, setUsers] = useState([]);
  useEffect(() => { get('/api/admin/users').then(setUsers); }, []);
  return users.map((u) => <div key={u.id}>{u.email} ({u.role})</div>);
}
