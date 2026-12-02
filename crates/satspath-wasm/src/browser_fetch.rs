//! Read a bounded browser response without buffering an unbounded body in WASM.

use js_sys::{Reflect, Uint8Array};
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{ReadableStreamDefaultReader, Response};

pub(crate) async fn read_limited(response: &Response, limit: usize) -> Result<Vec<u8>, String> {
    let stream = response.body().ok_or("missing response body")?;
    let reader: ReadableStreamDefaultReader = stream.get_reader().unchecked_into();
    let mut bytes = Vec::new();
    loop {
        let chunk = JsFuture::from(reader.read())
            .await
            .map_err(|_| "response interrupted")?;
        let done = Reflect::get(&chunk, &"done".into()).map_err(|_| "invalid response chunk")?;
        if done.as_bool() == Some(true) {
            return Ok(bytes);
        }
        let value = Reflect::get(&chunk, &"value".into()).map_err(|_| "invalid response chunk")?;
        let value: Uint8Array = value.dyn_into().map_err(|_| "invalid response bytes")?;
        if bytes.len() + value.length() as usize > limit {
            let _ = reader.cancel();
            return Err("response exceeds size limit".into());
        }
        bytes.extend(value.to_vec());
    }
}
