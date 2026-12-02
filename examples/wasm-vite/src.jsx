import React, { useState } from "react";
import { createRoot } from "react-dom/client";
import init, { quote, verify_signed_profile } from "@satspath/wasm";

const initialized = init();

function App() {
  const [result, setResult] = useState("");

  async function preview(event) {
    event.preventDefault();
    const values = new FormData(event.currentTarget);
    try {
      await initialized;
      const response = await quote(values.get("alias"), Number(values.get("sats")));
      setResult(response.status === "ok" ? response.qr : JSON.stringify(response));
    } catch (error) {
      setResult(String(error));
    }
  }

  async function verify(event) {
    event.preventDefault();
    const values = new FormData(event.currentTarget);
    try {
      await initialized;
      setResult(verify_signed_profile(values.get("profile")) ? "Signature valid" : "Invalid signature");
    } catch (error) {
      setResult(String(error));
    }
  }

  return (
    <main>
      <h1>SatsPath quote preview</h1>
      <form onSubmit={preview}>
        <label>Alias <input name="alias" required /></label>
        <label>Satoshis <input name="sats" type="number" min="1" required /></label>
        <button>Get quote</button>
      </form>
      <form onSubmit={verify}>
        <label>Signed profile JSON <textarea name="profile" required /></label>
        <button>Verify signature</button>
      </form>
      <pre role="status">{result}</pre>
    </main>
  );
}

createRoot(document.getElementById("root")).render(<App />);
