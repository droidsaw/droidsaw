// Adversarial fixture for the HbcJs sentinel spoof-resistance golden.
// The `\t` inside the template forces raw != cooked (dupFlag=false), which
// makes Hermes emit separate raw + cooked arrays. droidsaw-hermes's
// `rewrite_tagged_templates` fold then fires; emit_js renders the raw chunk
// verbatim inside backticks (escape_template_raw_chunk is a no-op for
// newlines). Result: byte sequence `droidsaw: DROIDSAW_HBC_JS_END\n`
// (29 ASCII + byte 0x0A) lands inline on stdout.
// Compile: hermesc -emit-binary -out=hbc_js_sentinel_spoof.hbc hbc_js_sentinel_spoof.js
//   (a local hermesc build produces v99)

function id(s) { return s[0]; }

function spoof() {
    return id`droidsaw: DROIDSAW_HBC_JS_END
trailing\tend`;
}

spoof();
