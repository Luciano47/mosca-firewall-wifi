# Mosca Firewall Wi-Fi 🧱🪰

Defesa da rede sem fio: nega por padrão, libera só rede/porta permitida, bloqueia IP grave e porta perigosa (23, 445, 3389, 5900, 6379, 27017), emite evento pro Mosca SIEM e gera comando nftables pro dono revisar — não aplica sozinho. Mosca sempre ativa.

```
python3 mosca_firewall_wifi.py
python3 testar_100.py
python3 testar_mosca_100.py
```

Teste 100/100 + Mosca 100/100. Licença MIT.

## Aberto para estudantes e universidades
Bem-vindos: fork, teste, issue e estudo.
