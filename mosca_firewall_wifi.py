"""Mosca Firewall Wi-Fi: defesa da rede sem fio. Nega por padrão, libera só o permitido, bloqueia IP grave e emite pro SIEM. Gera comando nftables pro dono revisar, não aplica sozinho."""
from mosca_seguranca import MoscaSeguranca
PERIGOSAS={23,445,3389,5900,6379,27017}
class Firewall:
 def __init__(s):
  s.mosca=MoscaSeguranca(); s.liberadas=['192.168.100.0/24']; s.portas={443,8443}; s.bloqueados=set(); s.eventos=[]
 def _emit(s,tipo,ip,sev,msg):
  e={"programa":"mosca-firewall-wifi","tipo":tipo,"ip":ip,"severidade":sev,"mensagem":msg}; s.eventos.append(e); return e
 def avaliar(s,ip,porta,rede=None):
  if ip in s.bloqueados: return s._emit("bloqueio",ip,95,"IP bloqueado tentando de novo")
  if porta in PERIGOSAS: s.bloqueados.add(ip); return s._emit("bloqueio",ip,100,f"Porta perigosa {porta} bloqueada")
  if porta not in s.portas: return s._emit("negado",ip,60,f"Porta {porta} não liberada")
  if rede and rede not in s.liberadas: return s._emit("negado",ip,70,"Rede não liberada")
  return s._emit("liberado",ip,10,"Tráfego permitido")
 def comando(s): return "nft add rule inet filter input ip saddr { "+" ".join(sorted(s.bloqueados))+" } drop" if s.bloqueados else "# sem bloqueios"
if __name__=="__main__":
 f=Firewall(); print(f.avaliar("1.2.3.4",23)); print(f.comando())
