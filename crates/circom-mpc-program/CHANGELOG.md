# Changelog

## [0.2.0](https://github.com/TaceoLabs/circom-mpc-compiler/compare/taceo-circom-mpc-program-v0.1.0...taceo-circom-mpc-program-v0.2.0)

### ⛰️ Features


- *(vm)* Check that all parties agree on program and public inputs - ([2b4cf85](https://github.com/TaceoLabs/circom-mpc-compiler/commit/2b4cf85832b38b526cf21170dd71681bd0286edd))
- [**breaking**] Default to BLS12-381's scalar field - ([6d473fb](https://github.com/TaceoLabs/circom-mpc-compiler/commit/6d473fb682ca5bdc9713771abcb7012c4476f021))
- Compile and run circuits over BLS12-381's scalar field - ([02a5e35](https://github.com/TaceoLabs/circom-mpc-compiler/commit/02a5e3529663ef11dca57fad1ed3fe0afee1d829))

### 🐛 Bug Fixes


- *(program)* Reject overlapping input signals instead of panicking - ([1d534b5](https://github.com/TaceoLabs/circom-mpc-compiler/commit/1d534b5b81d73d57be25996d589fe6fca59306e4))

### 🚜 Refactor


- *(vm)* Apply style and performance review to the Shamir backend - ([330b2ad](https://github.com/TaceoLabs/circom-mpc-compiler/commit/330b2ad4718adc912cada58e1a8b354b4d040774))

### 📚 Documentation


- Removed references to security audit numbering - ([9628120](https://github.com/TaceoLabs/circom-mpc-compiler/commit/9628120094dcedbec86952736e37c1dcb8b79fb7))

### 🌀 Other


- *(deps)* Bump co-snarks to ea19700 and drop unused deps - ([0f90e5b](https://github.com/TaceoLabs/circom-mpc-compiler/commit/0f90e5ba2db4a0381e8a79f18be07559a5dabffe))


## [0.1.0]

### ⛰️ Features


- Init from private repo - ([b6dbf20](https://github.com/TaceoLabs/circom-mpc-compiler/commit/b6dbf209632698d13048699322d0269ec662a0a8))

### 🚜 Refactor


- *(program)* Make every Program valid by construction - ([d312f93](https://github.com/TaceoLabs/circom-mpc-compiler/commit/d312f93875bb13867cb4a03a756807da41e33e95))
- Use version1 for compilation after migration from private repo - ([ad8bcbc](https://github.com/TaceoLabs/circom-mpc-compiler/commit/ad8bcbc9380b18317bf9aa610ee343c3419eef28))

