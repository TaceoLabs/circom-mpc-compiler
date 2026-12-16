# Changelog

## [0.1.1](https://github.com/TaceoLabs/circom-mpc-compiler/compare/taceo-circom-mpc-vm-v0.1.0...taceo-circom-mpc-vm-v0.1.1)

### ⛰️ Features


- *(vm)* Add a Shamir backend with accelerators and preprocessing - ([1c437de](https://github.com/TaceoLabs/circom-mpc-compiler/commit/1c437de4982727b60ed1aee48a47bd59dc29369e))
- *(vm)* Check that all parties agree on program and public inputs - ([2b4cf85](https://github.com/TaceoLabs/circom-mpc-compiler/commit/2b4cf85832b38b526cf21170dd71681bd0286edd))
- Compile and run circuits over BLS12-381's scalar field - ([02a5e35](https://github.com/TaceoLabs/circom-mpc-compiler/commit/02a5e3529663ef11dca57fad1ed3fe0afee1d829))

### 🐛 Bug Fixes


- *(vm)* Harden the Shamir driver after the security audit - ([ab4cdd9](https://github.com/TaceoLabs/circom-mpc-compiler/commit/ab4cdd9af10075bfd79e480781e07790b26ade29))
- *(vm)* Keep a locally failing party in the consistency round - ([6e71cf7](https://github.com/TaceoLabs/circom-mpc-compiler/commit/6e71cf7dc6cf10d9d21ae1cf3f59f34c28d51afe))

### 🚜 Refactor


- *(vm)* Apply style and performance review to the Shamir backend - ([330b2ad](https://github.com/TaceoLabs/circom-mpc-compiler/commit/330b2ad4718adc912cada58e1a8b354b4d040774))

### 🧪 Testing


- Add extensive shamir tests - ([84929c7](https://github.com/TaceoLabs/circom-mpc-compiler/commit/84929c74e7a7be81a5bab62e2758bf0f8cbb270e))

### 🌀 Other


- *(deps)* Bump co-snarks to ea19700 and drop unused deps - ([0f90e5b](https://github.com/TaceoLabs/circom-mpc-compiler/commit/0f90e5ba2db4a0381e8a79f18be07559a5dabffe))
- Fix doc comment - ([3859f51](https://github.com/TaceoLabs/circom-mpc-compiler/commit/3859f516150a37d2678fb82fb2affc6c5bd428cf))
- Cargo fmt - ([83b70a4](https://github.com/TaceoLabs/circom-mpc-compiler/commit/83b70a456dbca5d93aa8702aef51f0d82c6fa1a7))


## [0.1.0]

### ⛰️ Features


- Init from private repo - ([b6dbf20](https://github.com/TaceoLabs/circom-mpc-compiler/commit/b6dbf209632698d13048699322d0269ec662a0a8))

### 🚜 Refactor


- *(poseidon2)* Write requested results straight into a flat buffer via RequestPlan - ([f3b10c5](https://github.com/TaceoLabs/circom-mpc-compiler/commit/f3b10c5faeb25af97ea41c88cc13e245f76517a8))
- *(program)* Make every Program valid by construction - ([d312f93](https://github.com/TaceoLabs/circom-mpc-compiler/commit/d312f93875bb13867cb4a03a756807da41e33e95))

### 📚 Documentation


- Fix some docs and add --document-private-items to CI - ([34b41d3](https://github.com/TaceoLabs/circom-mpc-compiler/commit/34b41d31275b40c17c6d10e6593a03f22dae9c88))

### ⚡ Performance


- *(iszero)* Batch the plain-path inversions across a batch - ([0433339](https://github.com/TaceoLabs/circom-mpc-compiler/commit/0433339349d1656ebf0fae297ab4affc0969b3c7))
- *(poseidon2)* Reuse round buffers instead of allocating per round - ([cc35bd2](https://github.com/TaceoLabs/circom-mpc-compiler/commit/cc35bd2bf29f09ad1a229d588920849533ca6b2a))
- *(poseidon2)* Replace small constant multiplications with additions - ([6c7872e](https://github.com/TaceoLabs/circom-mpc-compiler/commit/6c7872e14938322aee313ff236fff24163f00c23))
- *(vm)* Build the public and secret witness parts separately - ([b05a86a](https://github.com/TaceoLabs/circom-mpc-compiler/commit/b05a86ab8d28f2ddc69abb53d5c04e5c7af1e921))
- Use MontFp over string parsing and use rayon to batch plain poseidon calls ([#21](https://github.com/TaceoLabs/circom-mpc-compiler/pull/21)) - ([9694039](https://github.com/TaceoLabs/circom-mpc-compiler/commit/96940392d3a5c5b40843fa453a1b0b136b99cc0c))

