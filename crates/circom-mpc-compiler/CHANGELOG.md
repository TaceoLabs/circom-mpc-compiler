# Changelog

## [0.2.0](https://github.com/TaceoLabs/circom-mpc-compiler/compare/taceo-circom-mpc-compiler-v0.1.0...taceo-circom-mpc-compiler-v0.2.0)

### ⛰️ Features


- *(cli)* Adds version flag - ([6196a62](https://github.com/TaceoLabs/circom-mpc-compiler/commit/6196a6208b81478e3ae5206a54122aa1c6033e73))
- *(frontend)* Report gadget substitutions during compilation - ([666dec9](https://github.com/TaceoLabs/circom-mpc-compiler/commit/666dec9030283fa76f34381ff2fe7fc57a772944))
- [**breaking**] Default to BLS12-381's scalar field - ([6d473fb](https://github.com/TaceoLabs/circom-mpc-compiler/commit/6d473fb682ca5bdc9713771abcb7012c4476f021))
- Compile and run circuits over BLS12-381's scalar field - ([02a5e35](https://github.com/TaceoLabs/circom-mpc-compiler/commit/02a5e3529663ef11dca57fad1ed3fe0afee1d829))

### 🐛 Bug Fixes


- *(frontend)* Check constant address arithmetic for overflow - ([62332d5](https://github.com/TaceoLabs/circom-mpc-compiler/commit/62332d550fd611a72c6dd1f0c73a70a8d5eca4a9))
- *(frontend)* Reject unknown --mpc-public-input names - ([da55579](https://github.com/TaceoLabs/circom-mpc-compiler/commit/da5557948ea601b14d676b59db720a5e4388943a))
- *(frontend)* Fold `<<` and `>>` with circom's semantics - ([cba1902](https://github.com/TaceoLabs/circom-mpc-compiler/commit/cba1902c1865b09cd1541fddff223a616db8d71c))
- *(mpc)* Keep round operand order in sync with wide_schedule's sort - ([2c41ac8](https://github.com/TaceoLabs/circom-mpc-compiler/commit/2c41ac80c59c92b683114071b25111964832e16b))

### 📚 Documentation


- Removed references to security audit numbering - ([9628120](https://github.com/TaceoLabs/circom-mpc-compiler/commit/9628120094dcedbec86952736e37c1dcb8b79fb7))


## [0.1.0]

### ⛰️ Features


- Init from private repo - ([b6dbf20](https://github.com/TaceoLabs/circom-mpc-compiler/commit/b6dbf209632698d13048699322d0269ec662a0a8))

### 🚜 Refactor


- *(program)* Make every Program valid by construction - ([d312f93](https://github.com/TaceoLabs/circom-mpc-compiler/commit/d312f93875bb13867cb4a03a756807da41e33e95))

### 📚 Documentation


- Fix some docs and add --document-private-items to CI - ([34b41d3](https://github.com/TaceoLabs/circom-mpc-compiler/commit/34b41d31275b40c17c6d10e6593a03f22dae9c88))

### ⚡ Performance


- Use MontFp over string parsing and use rayon to batch plain poseidon calls ([#21](https://github.com/TaceoLabs/circom-mpc-compiler/pull/21)) - ([9694039](https://github.com/TaceoLabs/circom-mpc-compiler/commit/96940392d3a5c5b40843fa453a1b0b136b99cc0c))

