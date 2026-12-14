# Cofre

App Android pra guardar tokens e chaves (token do bot, secret da SyncPay,
etc.) **só no seu celular**, criptografados, com desbloqueio por senha ou
digital/rosto.

- 100% local: o app **não tem permissão de internet** — não é promessa,
  é o Android que impede
- Cada item guarda **várias informações**: ex. item "SyncPay" com os
  campos `client_id` e `client_secret` (botão "+ campo" pra adicionar
  mais, dá pra remover campo e editar o item depois)
- Adicionar, buscar (por nome ou rótulo), copiar com um toque, ver e
  apagar — copiar/ver é por campo
- Valores mascarados na lista (só começo e fim)
- Mini animação de abertura (~1s; tocar na tela pula)
- Minimizou o app, ele tranca sozinho
- Backup exportável/importável, criptografado com a mesma senha

## Como a segurança funciona (sem enrolação)

1. Suas chaves ficam num arquivo dentro do app, **criptografado com
   AES-GCM**. A chave dessa criptografia nasce da sua senha, passada por
   um processo pesado de propósito (PBKDF2, 310 mil voltas) pra
   dificultar chute de senha. Sem a senha, o arquivo é só um monte de
   bytes sem sentido.
2. **A biometria não é enfeite.** Quando você ativa, a chave do cofre é
   guardada cifrada dentro do cofre de chaves do Android (Keystore),
   com a regra "só funciona depois da digital/rosto". Sem a sua
   biometria, o próprio Android se recusa a decifrar. Se alguém
   cadastrar uma digital nova no aparelho, essa chave é destruída
   automaticamente e o app volta a pedir a senha.
3. A senha continua existindo como reserva — biometria é atalho, não
   substitui a senha.
4. O app bloqueia print de tela e não mostra o conteúdo na tela de
   apps recentes. Ao copiar uma chave, ela é marcada como sensível
   (o Android esconde a prévia) e a área de transferência é limpa
   depois de 1 minuto.
5. Sem backup automático na nuvem (`allowBackup` desligado).

> ⚠️ **Se esquecer a senha, não tem recuperação.** Nem eu, nem você,
> nem o Google abrem. Guarda a senha num lugar seguro (de cabeça ou
> anotada fora do celular).

Detalhe técnico: a biometria usa o `BiometricPrompt` do próprio
Android (API 28+), sem biblioteca externa — por isso o projeto compila
igualzinho ao app de fornecedores, sem AndroidX. Em aparelho muito
antigo (Android 8/8.1), o cofre abre só com senha.

## Como compilar (igual ao app de fornecedores)

A compilação é feita pelo GitHub Actions, que publica o `Cofre.apk`
na release `apk` do repositório. Passo a passo:

1. No GitHub, cria um repositório novo chamado **`cofre-app`**
   (pode ser privado — o código não tem nenhum segredo seu, mas
   privado também funciona e o Actions compila igual).
2. Sobe os arquivos deste projeto pelo navegador. **Atenção:** sobe
   pasta por pasta, entrando em cada pasta no GitHub antes de enviar
   os arquivos dela — se arrastar tudo de uma vez, o GitHub achata as
   pastas e o build quebra (foi o que aconteceu no app de
   fornecedores). A estrutura tem que ficar assim:

   ```
   cofre-app/
   ├── settings.gradle
   ├── build.gradle
   ├── .github/workflows/build-apk.yml
   └── app/
       ├── build.gradle
       └── src/main/
           ├── AndroidManifest.xml
           ├── java/com/estelar/cofre/MainActivity.java
           └── res/...
   ```

   Dica: sobe o `.github/workflows/build-apk.yml` **por último**, pra
   compilação só rodar quando o código já estiver completo.
3. Vai na aba **Actions** do repositório e espera o "Build APK"
   ficar verde (leva ~1 minuto).
4. Vai em **Releases**, baixa o `Cofre.apk` e instala no celular
   (permite instalar de fonte desconhecida se ele pedir).

Pra atualizar depois: muda o arquivo, sobe de novo pelo navegador,
espera o Actions, baixa o APK novo e instala por cima — suas chaves
guardadas continuam lá.

## Como usar

1. **Primeira abertura:** cria a senha do cofre (mínimo 6 caracteres)
   e confirma. O app oferece ativar a digital/rosto na hora.
2. **Guardar:** botão **+ Novo item** → nome do item (ex.: "SyncPay")
   → cada informação é um campo com rótulo + valor (ex.: rótulo
   `client_id`, valor colado; **+ campo** pra `client_secret`, etc.)
   → Guardar. Item de uma informação só (ex.: "Token do bot") é um
   campo só, sem problema. Guardar com o nome de um item que já
   existe pede confirmação e substitui os campos dele.
3. **Abrir/copiar:** toca no item pra ver os campos; cada campo tem
   seu botão **Copiar**. Item de um campo só também copia direto da
   lista. Cola onde precisar (ex.: no terminal do Cloudflare). Em 1
   minuto a área de transferência é limpa sozinha.
4. **Ver:** mostra o valor inteiro do campo (pede a digital de novo,
   se a biometria estiver ativada). **Editar** abre o item pra mudar
   nome, rótulos e valores, adicionar ou remover campos.
5. **Trancar:** botão Trancar, ou só minimizar o app.
6. **Backup:** Exportar gera um arquivo `cofre-backup.json`
   criptografado — guarda ele onde quiser (Drive, pendrive, e-mail pra
   você mesmo); sem a senha ele não abre. Importar pede a senha do
   backup e substitui o conteúdo atual. Backup antigo (de quando cada
   item tinha um valor só) importa normalmente: o valor vira um campo
   chamado "valor" — o mesmo vale pras chaves já guardadas no
   aparelho, que migram sozinhas na primeira abertura da versão nova.

## Limitações honestas

- Android 8/8.1 (API 26/27): sem biometria, só senha.
- Se trocar de celular sem exportar o backup antes, as chaves ficam
  no aparelho velho — exporta o backup de vez em quando.
- Quem tiver seu celular desbloqueado **e** sua digital/senha abre o
  cofre. O app protege contra vazamento e curioso, não contra você
  mesmo entregando o acesso.
