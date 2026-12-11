# Module 7 lab data

The certificates here were made with OpenSSL 3.0 (`ca.cnf`), served with `openssl s_server`,
and the `*_sc.txt` / `*_x509.txt` files are captured `openssl s_client` and `openssl x509` output.
Private keys are not kept. To rebuild `modules/m07.js` after editing the template:

    python3 gen.py
    python3 -c "open('../../modules/m07.js','w').write(open('m07.tpl.js').read().replace('__DATA__',open('ship.json').read()))"
