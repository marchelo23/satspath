/** The application authenticates the user before calling its claim endpoint. */
export async function claimAlias(endpoint, { name, domain }, request = fetch) {
  const response = await request(endpoint, {
    method: "POST",
    credentials: "same-origin",
    redirect: "error",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ name, domain }),
  });
  if (!response.ok) throw new Error(`Alias claim failed (${response.status})`);
  return response.json();
}
