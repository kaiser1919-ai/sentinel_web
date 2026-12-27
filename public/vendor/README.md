# Pinned Markdown compiler

Marked18.1.1, MIT; downloaded21.10.2026 from the official npm tarball:
https://registry.npmjs.org/marked/-/marked-18.1.1.tgz
Upstream documentation: https://marked.js.org/

Tarball SHA512 (verified before reading members):
`zEGgrtUG8crk+TrMacJSVABU4DYDDkS8uqgU3ohrn/2fW9C2AEfUrO3m6IhpIpQpl7YcVpiXXC9cSMWDANT3dg==`
Vendored ESM SHA256:
`930457e5d55439f90465015cc507d3323366e80df5f7a701b61189d4e1046bda`

Only lib/marked.esm.js and LICENSE copied from the archive using extractfile;
no installation, package scripts, external CDN or runtime network dependencies.
Marked is NOT an HTML sanitizer. All output passes through message-format.mjs's
DOM-only allowlist; never pass compiler output to innerHTML/DOMParser.
Markdown images produce alt text, task checkboxes produce Unicode glyphs.
