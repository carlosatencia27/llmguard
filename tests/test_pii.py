from llmguard.pii import Vault, find_pii, luhn


def kinds(text):
    return [(k, v) for k, _, _, v in find_pii(text)]


def test_detects_colombian_personal_data():
    t = ("Soy Ana, cédula 1.020.304.050. Mi celular es +57 310 555 0101, correo ana@clientes.acme-andina.test, "
         "NIT 900.123.456-7 y pagué con 4111 1111 1111 1111.")
    assert kinds(t) == [("CEDULA", "1.020.304.050"), ("CELULAR", "+57 310 555 0101"),
                        ("EMAIL", "ana@clientes.acme-andina.test"), ("NIT", "900.123.456-7"),
                        ("TARJETA", "4111 1111 1111 1111")]


def test_no_false_positives_on_order_numbers_and_prices():
    # un número de pedido, un precio o una tarjeta que no pasa Luhn no son datos personales
    assert kinds("Tu pedido 1001 cuesta $45.900 y llega el 12/01. Referencia 4111 1111 1111 1112.") == []
    assert not luhn("4111111111111112") and luhn("4111111111111111")


def test_cedula_needs_its_keyword_and_can_end_a_sentence():
    assert kinds("Llamaré al 79.555.123") == []
    assert kinds("Cédula 79.555.123. Gracias") == [("CEDULA", "79.555.123")]


def test_vault_returns_only_the_owners_data():
    v = Vault()
    ctx, _ = v.redact("Bruno: cédula 79.555.123. Ana: celular 310 555 0101", "contexto")
    user, _ = v.redact("Mi celular es 310 555 0101", "usuario")
    assert "79.555.123" not in ctx and "310 555 0101" not in user
    out = f"Tu celular {user.split()[-1]} y la cédula de Bruno {ctx.split()[2]}"
    restored = v.restore(out, {"usuario"})
    assert "310 555 0101" in restored and "79.555.123" not in restored
    assert v.foreign_tags(out, {"usuario"}) == ["[CEDULA_1]"]
