# Análise das capturas

As capturas estão na pasta `wireshark/`. Os números entre parênteses são os números dos pacotes (coluna "No." do Wireshark) em cada arquivo.

Endereços envolvidos:

| Máquina | IP | MAC |
|---|---|---|
| gateway (servidor DHCP) | 192.168.10.1 | 08:00:27:f3:14:a0 |
| srv-infra (DNS e web) | 192.168.10.10 | 08:00:27:3a:d4:99 |
| srv-mail (SMTP e IMAP) | 192.168.10.20 | — |
| cliente | 192.168.10.100 (recebido por DHCP) | 08:00:27:6c:7a:77 |

## DHCP (`wireshark/dhcp.pcapng`)

Capturado no gateway, na interface `enp0s8`, com `tcpdump`, durante o reboot do cliente. O pacote 1 é um DHCP Release: no desligamento, o cliente devolve o endereço que tinha. Os pacotes 2 a 5 são a troca completa do boot, todos com o mesmo Transaction ID `0xac91d3d8`.

| Pacote | Mensagem | MAC origem | MAC destino | IP origem : porta | IP destino : porta |
|---|---|---|---|---|---|
| 2 | Discover | 08:00:27:6c:7a:77 | ff:ff:ff:ff:ff:ff | 0.0.0.0 : 68 | 255.255.255.255 : 67 |
| 3 | Offer | 08:00:27:f3:14:a0 | 08:00:27:6c:7a:77 | 192.168.10.1 : 67 | 192.168.10.100 : 68 |
| 4 | Request | 08:00:27:6c:7a:77 | ff:ff:ff:ff:ff:ff | 0.0.0.0 : 68 | 255.255.255.255 : 67 |
| 5 | ACK | 08:00:27:f3:14:a0 | 08:00:27:6c:7a:77 | 192.168.10.1 : 67 | 192.168.10.100 : 68 |

- **Discover (2)** e **Request (4)** saem de `0.0.0.0` para `255.255.255.255` porque o cliente ainda não tem IP e não sabe onde está o servidor. Por isso usa broadcast, tanto no IP quanto no Ethernet (`ff:ff:ff:ff:ff:ff`).
- **Offer (3)** oferece o endereço 192.168.10.100 (campo "Your (client) IP address"). O servidor já conhece o MAC do cliente pelo Discover e responde direto a ele.
- **Request (4)** pede o endereço oferecido (opção 50, Requested IP Address = 192.168.10.100) e indica qual servidor foi escolhido (opção 54, Server Identifier = 192.168.10.1). Vai em broadcast para que qualquer outro servidor DHCP da rede saiba que a oferta dele foi recusada.
- **ACK (5)** confirma a concessão.

Opções entregues no ACK (5), as mesmas do Offer (3):

| Opção | Valor |
|---|---|
| (1) Subnet Mask | 255.255.255.0 |
| (3) Router | 192.168.10.1 |
| (6) Domain Name Server | 192.168.10.10 |
| (15) Domain Name | cardeal.local |
| (119) Domain Search | cardeal.local |
| (51) Lease Time | 3600 s |
| (58) Renewal Time | 900 s |
| (59) Rebinding Time | 1800 s |
| (54) Server Identifier | 192.168.10.1 |

Pilha de protocolos: DHCP sobre UDP (porta 67 no servidor, 68 no cliente) sobre IP sobre Ethernet.

## DNS (`wireshark/dns.pcapng`)

Capturado no cliente com `tshark`. Todas as consultas vão do cliente (192.168.10.100, porta UDP aleatória) para o servidor DNS 192.168.10.10, porta 53, e é ele quem responde. As respostas trazem o flag `aa` (resposta autoritativa), porque o srv-infra é o servidor mestre da zona.

| Consulta | Resposta | Nome consultado | Tipo | Resposta do servidor 192.168.10.10 |
|---|---|---|---|---|
| 2 | 3 | www.cardeal.local | A | 192.168.10.10 |
| 5 | 6 | mail.cardeal.local | A | 192.168.10.20 |
| 9 | 10 | cardeal.local | MX | 10 mail.cardeal.local (com o A 192.168.10.20 na seção adicional) |
| 12 | 13 | 20.10.168.192.in-addr.arpa | PTR | srv-mail.cardeal.local |

Cada resposta tem o mesmo ID da consulta correspondente (por exemplo `0x9464` nos pacotes 2 e 3) e volta para a mesma porta de origem usada na consulta (por exemplo 45484). A consulta reversa (PTR) usa o IP de trás para frente sob o domínio `in-addr.arpa`.

Pilha de protocolos: DNS sobre UDP 53 sobre IP.

## HTTP (`wireshark/http.pcapng`)

Capturado no cliente durante `curl http://www.cardeal.local/`. Os pacotes 2 a 5 são a resolução DNS do nome `www.cardeal.local` (A = 192.168.10.10), feita antes da conexão.

Three-way handshake TCP, entre a porta 52112 do cliente e a porta 80 do servidor:

| Pacote | Origem → Destino | Flags | Seq / Ack (relativos) |
|---|---|---|---|
| 6 | 192.168.10.100:52112 → 192.168.10.10:80 | SYN | Seq=0 |
| 7 | 192.168.10.10:80 → 192.168.10.100:52112 | SYN, ACK | Seq=0, Ack=1 |
| 8 | 192.168.10.100:52112 → 192.168.10.10:80 | ACK | Seq=1, Ack=1 |

Requisição e resposta:

- **Pacote 9:** `GET / HTTP/1.1` com o cabeçalho `Host: www.cardeal.local` (User-Agent `curl/8.14.1`). A URL acessada é `http://www.cardeal.local/`.
- **Pacote 11:** `HTTP/1.1 200 OK`, `Content-Type: text/html`, servidor `Apache/2.4.71 (Debian)`, com a página da Cardeal Ltda.
- **Pacotes 14 a 16:** encerramento da conexão (FIN, ACK do cliente; FIN, ACK do servidor; ACK final).

Pilha de protocolos: HTTP sobre TCP 80 sobre IP.

## E-mail (`wireshark/email.pcapng`)

Capturado no cliente. Primeiro o `swaks` envia uma mensagem de `ana@cardeal.local` para `bruno@cardeal.local` por SMTP. Depois o `curl` lê a primeira mensagem da caixa do `bruno` por IMAP.

### SMTP (cliente porta 37538 ↔ servidor porta 25)

| Pacote | Sentido | Conteúdo |
|---|---|---|
| 9, 10, 11 | — | handshake TCP (SYN, SYN-ACK, ACK) |
| 16 | servidor → cliente | `220 srv-mail.cardeal.local ESMTP Postfix (Debian)` |
| 21 | cliente → servidor | `EHLO cliente.cardeal.local` |
| 23 | servidor → cliente | `250-srv-mail.cardeal.local` e a lista de extensões |
| 24 | cliente → servidor | `MAIL FROM:<ana@cardeal.local>` |
| 26 | servidor → cliente | `250 2.1.0 Ok` |
| 27 | cliente → servidor | `RCPT TO:<bruno@cardeal.local>` |
| 30 | servidor → cliente | `250 2.1.5 Ok` |
| 31 | cliente → servidor | `DATA` |
| 33 | servidor → cliente | `354 End data with <CR><LF>.<CR><LF>` |
| 34 | cliente → servidor | cabeçalhos e corpo da mensagem (`Subject: Captura Cardeal`), terminados por `.` |
| 37 | servidor → cliente | `250 2.0.0 Ok: queued as 0167220A9F` |
| 38 | cliente → servidor | `QUIT` |
| 40 | servidor → cliente | `221 2.0.0 Bye` |

Entre o handshake e a saudação, os pacotes 14 e 15 mostram o srv-mail fazendo uma consulta reversa (PTR `100.10.168.192.in-addr.arpa`) ao DNS 192.168.10.10 sobre o cliente que acabou de se conectar. Só depois disso ele envia o `220`. A resposta é `No such name`, porque os endereços distribuídos por DHCP não estão na zona reversa. Por isso o cabeçalho `Received` da mensagem registra o cliente como `unknown [192.168.10.100]`.

### IMAP (cliente porta 56280 ↔ servidor porta 143)

| Pacote | Sentido | Conteúdo |
|---|---|---|
| 50, 51, 52 | — | handshake TCP (SYN, SYN-ACK, ACK) |
| 53 | servidor → cliente | `* OK [CAPABILITY ... AUTH=PLAIN] Dovecot ready.` |
| 55 / 57 | cliente / servidor | `A001 CAPABILITY` / `A001 OK` |
| 58 | cliente → servidor | `A002 AUTHENTICATE PLAIN AGJydW5vAGNhcmRlYWwxMjM=` |
| 60 | servidor → cliente | `A002 OK Logged in` |
| 61 | cliente → servidor | `A003 SELECT INBOX` |
| 63 | servidor → cliente | `A003 OK [READ-WRITE] Select completed` |
| 64 | cliente → servidor | `A004 UID FETCH 1 BODY[]` |
| 66 | servidor → cliente | a mensagem (`From: ana@cardeal.local`, `Subject: Teste Cardeal`) e `A004 OK Fetch completed` |
| 68 / 70 | cliente / servidor | `A005 LOGOUT` / `A005 OK Logout completed` |

O login é a etapa de autenticação do IMAP. O `curl` usou o comando `AUTHENTICATE PLAIN` em vez do comando `LOGIN`, porque o servidor anunciou `AUTH=PLAIN`. O efeito é o mesmo: usuário e senha trafegam sem criptografia. O valor `AGJydW5vAGNhcmRlYWwxMjM=` é só Base64, que não é criptografia, e decodifica para `\0bruno\0cardeal123`. Isso só é possível porque o Dovecot foi configurado de propósito com `auth_allow_cleartext = yes`, para que a autenticação apareça na captura. Num servidor real, a autenticação seria feita só sobre TLS (STARTTLS ou IMAPS na porta 993).

A mensagem lida (UID 1) é a primeira da caixa do bruno, enviada no teste da etapa anterior (`Teste Cardeal`). A mensagem enviada nesta captura (`Captura Cardeal`) ficou com o UID seguinte.

### Quem inicia a comunicação

No TCP, quem inicia é o cliente: ele envia o SYN (pacote 9 no SMTP, 50 no IMAP). Na camada de aplicação, quem fala primeiro é o servidor. Assim que a conexão é aceita, o servidor envia a saudação: `220` no SMTP (pacote 16) e `* OK ... Dovecot ready.` no IMAP (pacote 53). Só depois dela o cliente envia o primeiro comando (`EHLO` no pacote 21, `A001 CAPABILITY` no pacote 55).

Pilha de protocolos: SMTP sobre TCP 25 e IMAP sobre TCP 143, ambos sobre IP.
