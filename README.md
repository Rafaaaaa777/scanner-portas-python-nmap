# Scanner de Portas com Python e Nmap

Aplicação em Python com interface gráfica Tkinter para apoiar atividades de estudo de redes e identificação de serviços em hosts autorizados. O projeto utiliza a biblioteca `python-nmap` para se comunicar com o Nmap.

## Funcionalidades

- Interface gráfica para informar o endereço IP de destino
- Configuração do intervalo de portas a analisar
- Execução de varreduras por meio do Nmap
- Exibição dos resultados na interface

## Tecnologias

- Python 3
- Nmap
- python-nmap
- Tkinter
- Threading e tarefas concorrentes

## Pré-requisitos

1. Python 3 instalado.
2. Nmap instalado no sistema e disponível no caminho configurado pela aplicação.
3. Biblioteca Python:

```bash
pip install python-nmap
```

## Como executar

```bash
python port-scanner.py
```

## Uso responsável

Utilize a ferramenta somente em equipamentos, redes e ambientes de laboratório que sejam seus ou para os quais você tenha autorização explícita. Não execute varreduras em redes de terceiros sem permissão.

## Objetivo acadêmico

Projeto para praticar conceitos de TCP/IP, portas, serviços de rede, integração entre Python e ferramentas de diagnóstico e construção de interfaces gráficas.
