const crypto = require('crypto');
crypto.createHash('sha512');
const encapsulated = hybridKemEncapsulate(key);
const signature = mlDsaSign(key, msg);
