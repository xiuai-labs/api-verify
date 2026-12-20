# Third-Party Notices

This project incorporates and adapts open-source algorithms, reference data, and design patterns under permissive licenses. All upstream copyright and permission notices are preserved in full below.

---

## 1. Ikaleio/dubias (`lmfpd-sdk`)

- Upstream Repository: https://github.com/Ikaleio/dubias
- License: MIT
- Used Components:
  - Unmodified 84-model numeric fingerprint detector artifact (`shared_detector.bin`, SHA-256 verified against upstream)
  - 751-dimensional Hellinger, ordered-block, positional, and sequence feature extraction, shortlist reranking (WASM v2), temperature calibration, sequence-shape anti-spoofing gate, and minimum-value distribution anomaly check
  - Unmodified 62-class Bayesian EC² tokenizer probe bank (`tokenizer_bank.json`) and posterior/active-probing algorithm
  - Multi-language random integer challenge templates and Prompt Image Mode methodology
  - Stateless single-file Cloudflare Worker CORS proxy architecture (hardened with strict SSRF protection and IP rate limiting)

```text
MIT License

Copyright (c) 2026 xqy2006 / Ikaleio/dubias contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 2. xqy2006/ModelTrace

- Upstream Repository: https://github.com/xqy2006/ModelTrace
- License: MIT
- Used Components:
  - Open-set attribution rejection criteria (absolute confidence floor, top-1 vs. top-2 rival dominance ratio gate, and explicit out-of-library model rejection to prevent forced closed-set Softmax misattribution)

```text
MIT License

Copyright (c) 2026 xqy2006

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
