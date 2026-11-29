package minertrap

// PoolsSHA256 is the SHA-256 of miner-pools.txt as this version ships it
// (TestPoolsSHA256 keeps the two in step: change the list, then this). aba
// install puts in place only a list next to aba.exe that matches it: that
// folder is the person's (install.ps1's download folder) and a list of
// their making would send any name they like (github.com, a bank) to the
// trap for the whole PC. A hash isn't the pools' names, so it doesn't look
// like a miner to antivirus engines (see PoolsFileName).
const PoolsSHA256 = "a90aa8ab970e5a48b81f09683aa910273131f466624a06025ca38dc0a7fbc759"
