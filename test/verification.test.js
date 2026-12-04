const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const {SDJWTException} = require('@sd-jwt/utils');
const app = require('../src/server');
const {verificationFailure} = require('../src/verification-outcome');

const issuer = crypto.generateKeyPairSync('ed25519');
const issuerJwk = issuer.publicKey.export({format:'jwk'});
function jwt(header, payload, key, algorithm=null) {
  const data = [header,payload].map(value=>Buffer.from(JSON.stringify(value)).toString('base64url')).join('.');
  return data+'.'+crypto.sign(algorithm,Buffer.from(data),{key,dsaEncoding:'ieee-p1363'}).toString('base64url');
}
function credential(claims={}, header={}) {
  const now=Math.floor(Date.now()/1000);
  return jwt({alg:'EdDSA',typ:'dc+sd-jwt',jwk:issuerJwk,...header},
    {iss:'did:example:fixture',vct:'https://example.test/fixture',iat:now,exp:now+3600,...claims},issuer.privateKey)+'~';
}
async function endpoint(run) {
  const server=await new Promise(resolve=>{const s=app.listen(0,'127.0.0.1',()=>resolve(s));});
  const url=`http://127.0.0.1:${server.address().port}/verify`;
  try { await run(async body=>{
    const r=await fetch(url,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)});
    return {status:r.status,body:await r.json()};
  }); } finally {server.closeAllConnections(); await new Promise(resolve=>server.close(resolve));}
}

test('real issuer signature: valid, tampered, expired and required claims', async()=>endpoint(async verify=>{
  const valid=credential();
  const good=await verify({sdjwt:valid,disclosureFrame:[]});
  assert.equal(good.status,200); assert.equal(good.body.result.isValid,true);
  const pieces=valid.split('.');
  const payload=JSON.parse(Buffer.from(pieces[1],'base64url'));
  pieces[1]=Buffer.from(JSON.stringify({...payload,given_name:'tampered'})).toString('base64url');
  for(const body of [
    {sdjwt:pieces.join('.'),disclosureFrame:[]},
    {sdjwt:credential({exp:Math.floor(Date.now()/1000)-60}),disclosureFrame:[]},
    {sdjwt:valid,disclosureFrame:['missing_claim']}
  ]) {
    const r=await verify(body);
    assert.equal(r.status,200); assert.equal(r.body.result.isValid,false); assert.equal(r.body.claims,undefined);
  }
}));

test('real holder binding checks signature, SD hash, nonce and audience',async()=>endpoint(async verify=>{
  const holder=crypto.generateKeyPairSync('ec',{namedCurve:'P-256'});
  const base=credential({cnf:{jwk:holder.publicKey.export({format:'jwk'})}});
  const nonce='fixture-nonce',aud='fixture-audience';
  const kb=jwt({typ:'kb+jwt',alg:'ES256'},{iat:Math.floor(Date.now()/1000),nonce,aud,
    sd_hash:crypto.createHash('sha256').update(base).digest('base64url')},holder.privateKey,'sha256');
  const bound=base+kb;
  const good=await verify({sdjwt:bound,verifyKeyBinding:true,nonce,aud});
  assert.equal(good.status,200); assert.equal(good.body.result.isValid,true);
  for(const body of [
    {sdjwt:base,verifyKeyBinding:true,nonce,aud},
    {sdjwt:bound,verifyKeyBinding:true,nonce:'wrong',aud},
    {sdjwt:bound,verifyKeyBinding:true,nonce,aud:'wrong'},
    {sdjwt:base+jwt({typ:'kb+jwt',alg:'ES256'},{iat:Math.floor(Date.now()/1000),nonce,aud,sd_hash:'wrong'},holder.privateKey,'sha256'),verifyKeyBinding:true,nonce,aud}
  ]) {
    const r=await verify(body);
    assert.equal(r.status,200); assert.equal(r.body.result.isValid,false); assert.equal(r.body.claims,undefined);
  }
}));

test('DID transport failure remains unavailable and never leaks its body',async()=>endpoint(async verify=>{
  const resolver=await new Promise(resolve=>{const s=http.createServer((req,res)=>{res.writeHead(503);res.end('PRIVATE_UPSTREAM_BODY');}).listen(0,'127.0.0.1',()=>resolve(s));});
  const previous=process.env.DID_RESOLVER;
  process.env.DID_RESOLVER=`http://127.0.0.1:${resolver.address().port}`;
  try {
    const r=await verify({sdjwt:credential({}, {jwk:undefined,kid:'did:example:fixture#key'}),disclosureFrame:[]});
    assert.equal(r.status,503); assert.equal(r.body.code,'VERIFICATION_UNAVAILABLE');
    assert.equal(r.body.result,undefined); assert.ok(!JSON.stringify(r.body).includes('PRIVATE_UPSTREAM_BODY'));
  } finally {
    if(previous===undefined)delete process.env.DID_RESOLVER;else process.env.DID_RESOLVER=previous;
    resolver.closeAllConnections(); await new Promise(resolve=>resolver.close(resolve));
  }
}));

test('request shape and unknown errors never become false success or disclosed errors',async()=>endpoint(async verify=>{
  for(const body of [{},{sdjwt:12},{sdjwt:credential(),verifyKeyBinding:'false'},{sdjwt:credential(),disclosureFrame:{}}]) {
    const r=await verify(body); assert.equal(r.status,400);assert.equal(r.body.code,'INVALID_VERIFICATION_REQUEST');
  }
  for(const error of [Error('PRIVATE'),new SDJWTException('Hasher not found'),new SDJWTException('PRIVATE')]) {
    assert.deepEqual(verificationFailure(error),{status:503,code:'VERIFICATION_UNAVAILABLE',body:{code:'VERIFICATION_UNAVAILABLE'}});
  }
  assert.equal(verificationFailure(new SDJWTException('Status is not valid')).body.result.isValid,false);
}));

for (const mode of ['serialized jwk', 'did:jwk kid']) {
  test(`upstream holder confirmation ${mode} survives the verification-contract merge`, async()=>endpoint(async verify=>{
    const holder=crypto.generateKeyPairSync('ec',{namedCurve:'P-256'});
    const jwk=holder.publicKey.export({format:'jwk'});
    const cnf=mode==='serialized jwk' ? {jwk:JSON.stringify(jwk)} :
      {kid:'did:jwk:'+Buffer.from(JSON.stringify(jwk)).toString('base64url')+'#0'};
    const base=credential({cnf});
    const nonce='merged-nonce',aud='merged-audience';
    const payload={iat:Math.floor(Date.now()/1000),nonce,aud,
      sd_hash:crypto.createHash('sha256').update(base).digest('base64url')};
    const valid=await verify({sdjwt:base+jwt({typ:'kb+jwt',alg:'ES256'},payload,holder.privateKey,'sha256'),verifyKeyBinding:true,nonce,aud});
    assert.equal(valid.status,200);assert.equal(valid.body.result.isValid,true);
    const other=crypto.generateKeyPairSync('ec',{namedCurve:'P-256'});
    const wrong=await verify({sdjwt:base+jwt({typ:'kb+jwt',alg:'ES256'},payload,other.privateKey,'sha256'),verifyKeyBinding:true,nonce,aud});
    assert.equal(wrong.status,200);assert.equal(wrong.body.result.isValid,false);
  }));
}
