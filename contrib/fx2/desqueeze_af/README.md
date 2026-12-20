# In-Place De-Squeeze AF/Tracking Box Fix (`d43`–`d49`) — FX2 1.01

> **Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

Strictly in-place inside `cpActAfWindow` (`0x12853c`) & `cpActTrackingFrame` (`0x129934`), **0 `.text`-tail bytes**, `XN=0` compliant.
