export async function get(path) {
  const res = await fetch(path, { headers: { Authorization: 'Bearer ' + localStorage.token } });
  return res.json();
}

export async function post(path, body) {
  const res = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + localStorage.token },
    body: JSON.stringify(body),
  });
  return res.json();
}
