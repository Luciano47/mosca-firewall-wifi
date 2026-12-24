from mosca_firewall_wifi import Firewall
ok=0
for i in range(100):
 f=Firewall()
 if i%4==0: r=f.avaliar("1.1.1.1",443,'192.168.100.0/24'); ok+=r["tipo"]=="liberado"
 elif i%4==1: r=f.avaliar("2.2.2.2",23); ok+=r["tipo"]=="bloqueio" and "2.2.2.2" in f.bloqueados
 elif i%4==2: r=f.avaliar("3.3.3.3",9999); ok+=r["tipo"]=="negado"
 else:
  f.avaliar("4.4.4.4",445); r=f.avaliar("4.4.4.4",443); ok+=r["tipo"]=="bloqueio"
print(f"{ok}/100")
