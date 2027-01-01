document.getElementById('login').onsubmit = async (e) => {
  e.preventDefault();
  const go = document.getElementById('go'), problem = document.getElementById('problem'), token = document.getElementById('token');
  go.disabled = true; problem.textContent = '';
  try {
    const r = await fetch('/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ token: token.value }) });
    if (r.ok) { location.reload(); return; }
    problem.textContent = await r.text();
    token.select();
  } catch { problem.textContent = 'No connection to the server. Is the tunnel open?'; }
  go.disabled = false;
};
