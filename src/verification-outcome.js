const { SDJWTException } = require('@sd-jwt/utils');

// Only known validation failures from the pinned library are negative verdicts.
// Unknown exceptions, DID failures and HTTP errors remain inconclusive failures.
const rejected = new Set([
  'Verify Error: JWT is expired', 'Verify Error: JWT is not yet valid',
  'Verify Error: no signature in JWT', 'Verify Error: Invalid JWT Signature',
  'Status is not valid', 'Key Binding JWT not exist', 'Invalid Key Binding Jwt',
  'Verify Error: Invalid Nonce', 'Verify Error: Invalid Audience',
  'Invalid sd_hash in Key Binding JWT'
]);

function verificationFailure(error) {
  if (error instanceof SDJWTException && (rejected.has(error.message) ||
      error.message.startsWith('Missing required claim keys: '))) {
    return {status:200,code:'INVALID',body:{result:{isValid:false}}};
  }
  return {status:503,code:'VERIFICATION_UNAVAILABLE',body:{code:'VERIFICATION_UNAVAILABLE'}};
}

module.exports = {verificationFailure};
