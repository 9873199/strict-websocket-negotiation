"""Independent byte-level offline WebSocket handshake checks."""
import base64,hashlib,json,pathlib,sys
from unittest import mock
from urllib.parse import urlparse
import websocket
import websocket._core as core
import websocket._app as appmod
ROOT=pathlib.Path(sys.argv[1]);ROOT.mkdir(parents=True,exist_ok=True)
GUID='258EAFA5-E914-47DA-95CA-C5AB0DC85B11';results=[]
MODE=sys.argv[2] if len(sys.argv)>2 else 'all'
def accept(key):return base64.b64encode(hashlib.sha1((key+GUID).encode()).digest()).decode()
class Wire:
 def __init__(self,mode='good',shared=None):self.mode=mode;self.shared=shared if shared is not None else [];self.buffer=b'';self.sent=[];self.closed=0;self.key=None;self.correct=None;self.returned=None
 def send(self,data):
  self.sent.append(bytes(data))
  if data.startswith(b'GET '):
   headers=data.decode().split('\r\n');self.key=next(x.split(':',1)[1].strip() for x in headers if x.lower().startswith('sec-websocket-key:'));self.correct=accept(self.key);self.shared.append(self.key)
   a=self.correct
   if self.mode=='case':a=a.swapcase();assert a!=self.correct
   if self.mode=='wrong':a='AAAAAAAAAAAAAAAAAAAAAAAAAAA='
   if self.mode=='stale':a=accept(self.shared[0]);assert self.key!=self.shared[0]
   self.returned=a
   if self.mode=='redirect':self.buffer=b'HTTP/1.1 302 Found\r\nLocation: ws://next.invalid/\r\nSec-WebSocket-Protocol: stale.v1\r\n\r\n'
   else:
    lines=['HTTP/1.1 101 Switching Protocols','Upgrade: websocket','Connection: Upgrade','Sec-WebSocket-Accept: '+a]
    if self.mode!='missing':lines.append('Sec-WebSocket-Protocol: '+('other.v1' if self.mode=='unknown' else 'binary.v2,text.v2' if self.mode=='multiple' else 'binary.v2'))
    if self.mode=='duplicate-protocol':lines.append('sec-websocket-protocol: binary.v2')
    if self.mode=='duplicate-accept':lines.append('sec-websocket-accept: '+a)
    self.buffer=('\r\n'.join(lines)+'\r\n\r\n').encode()
  return len(data)
 def recv(self,n):data=self.buffer[:n];self.buffer=self.buffer[n:];return data
 def gettimeout(self):return None
 def settimeout(self,_):pass
 def close(self):self.closed+=1
 def shutdown(self,*_):self.closed+=1
def factory(wires):
 pool=list(wires)
 def connect(url,*args):
  u=urlparse(url);return pool.pop(0),(u.hostname,u.port or 80,u.path or '/')
 return connect
def execute(mode,offers=None,redirects=0,via_app=False):
 shared=[];wires=[Wire('redirect',shared) for _ in range(redirects)]+[Wire(mode,shared)];target=wires[-1]
 if via_app:
  opened=[];errors=[]
  def on_open(a):opened.append(True);a.sock.send('application');a.keep_running=False
  a=websocket.WebSocketApp('ws://source.invalid/',subprotocols=['binary.v2'],strict_subprotocol_negotiation=True,on_open=on_open,on_error=lambda a,e:errors.append(type(e).__name__))
  with mock.patch.object(core,'connect',side_effect=factory(wires)),mock.patch.object(appmod.Dispatcher,'read',return_value=None):a.run_forever(reconnect=0)
  connected=bool(opened);error=errors
 else:
  ws=websocket.WebSocket();error=None
  try:
   with mock.patch.object(core,'connect',side_effect=factory(wires)):ws.connect('ws://source.invalid/',subprotocols=['binary.v2','text.v2'] if offers is None else offers,strict_subprotocol_negotiation=True,redirect_limit=3)
  except Exception as ex:error=type(ex).__name__
  connected=ws.connected
  if connected:ws.send('application')
  preclosed=[w.closed for w in wires];ws.shutdown()
 wire={'connected':connected,'error':error,'socket_closed_before_user_cleanup':preclosed if not via_app else [w.closed for w in wires],'application_frames':sum(bool(b) and not b.startswith(b'GET ') and (b[0] & 0x0f) in (1,2) for b in target.sent),'generated_keys':shared,'request_sent':bool(target.sent),'accept_exact_match':target.returned==target.correct if target.correct else None,'accept_casefold_match':target.returned.lower()==target.correct.lower() if target.correct else None}
 return wire
def case(name,mode,expected,**kw):
 if MODE=='safe' and name not in ['valid_current_nonce','reject_duplicate-accept','two_redirects_fresh_nonces']:return
 if MODE=='binding' and name not in ['reject_case','app_rejects_case_changed_accept']:return
 try:
  data=execute(mode,**kw);good=data['connected']==expected
  if not expected:good=good and data['application_frames']==0 and (not data['request_sent'] or all(data['socket_closed_before_user_cleanup']))
  if kw.get('redirects'):good=good and len(set(data['generated_keys']))==kw['redirects']+1
  results.append({'name':name,'passed':good,'observed':data})
 except Exception as e:results.append({'name':name,'passed':False,'fixture_error':type(e).__name__+': '+str(e)})
case('valid_current_nonce','good',True)
for mode in ['missing','unknown','multiple','duplicate-protocol','duplicate-accept','wrong','case']:case('reject_'+mode,mode,False)
for offers in [[],[''],['binary.v2','binary.v2'],['bad\r\nX: y'],['two words']]:case('invalid_offers_'+repr(offers),'good',False,offers=offers)
case('two_redirects_fresh_nonces','good',True,redirects=2)
case('redirect_rejects_previous_nonce','stale',False,redirects=1)
case('redirect_duplicate_protocol_cleanup','duplicate-protocol',False,redirects=1)
case('app_valid_current_nonce','good',True,via_app=True)
case('app_rejects_case_changed_accept','case',False,via_app=True)
report={'source':websocket.__file__,'results':results,'passed':sum(x['passed'] for x in results),'failed':sum(not x['passed'] for x in results),'scope':'No network socket opened; transport factory supplies recording in-memory wires; handshake parser, fresh nonce generation, validation and app callbacks are actual product code.'}
(ROOT/'results.json').write_text(json.dumps(report,indent=2));print(json.dumps({'passed':report['passed'],'failed':[x['name'] for x in results if not x['passed']]}))
sys.exit(bool(report['failed']))
