# Contribuindo com o Noid

## Documentation Conventions

### Python

Docstrings no estilo Google, em português.

- **Módulo:** todo arquivo começa com uma docstring que diz o que o módulo faz e, quando não for óbvio, por quê.
- **Classe:** docstring logo abaixo de `class`, com o papel da classe.
- **Função ou método público:** resumo de uma linha, depois as seções que se aplicarem, nesta ordem: `Args:`, `Returns:`, `Raises:`. Uma seção sem conteúdo é omitida.
- **Tipos:** ficam nas anotações (type hints). A docstring explica o significado, não repete o tipo.
- **Dispensados:** funções privadas triviais (`_nome` com poucas linhas e nome autoexplicativo) e testes cujo nome já descreve o caso. Handlers de rota do FastAPI levam só o resumo de uma linha, porque o contrato aparece em `/docs`.

Template:

```python
def nome(param: Tipo, outro: Tipo = padrao) -> Retorno:
    """Resumo de uma linha no imperativo ou descritivo.

    Parágrafo opcional com o porquê: invariante, efeito colateral, decisão
    de segurança.

    Args:
        param: O que o valor representa.
        outro: O que muda quando ele é passado.

    Returns:
        O que volta e em que situação.

    Raises:
        PolicyError: Quando a política recusa a ação.
    """
```

Exemplo do repositório:

```python
def seed_devices(conn: Connection, path: Path) -> int:
    """Cadastra os dispositivos do dataset como ativos com IP fixo.

    Cada dispositivo vira um ativo (nome = `device_id`) e um vínculo IP→ativo
    no segmento `vlan-N`. Tipos clínicos e do núcleo bancário entram como
    protegidos. Rodar de novo não duplica nada.

    Args:
        conn: Conexão dentro de uma transação.
        path: Caminho do `devices.csv`.

    Returns:
        Quantos ativos foram criados nesta chamada.
    """
```
