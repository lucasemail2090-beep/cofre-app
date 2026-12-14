package com.estelar.cofre;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PersistableBundle;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.util.Base64;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.view.animation.DecelerateInterpolator;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Cofre local: guarda tokens/chaves criptografados so neste aparelho.
 *
 * Como a seguranca funciona (resumo; detalhes no README):
 * - Os itens ficam num arquivo interno (cofre.json) criptografado com
 *   AES-GCM. A chave vem da senha do cofre via PBKDF2 (310 mil voltas,
 *   sal aleatorio). Sem a senha, o arquivo e so um monte de bytes.
 * - A biometria NAO e decorativa: ao ativar, a chave do cofre e guardada
 *   cifrada por uma chave do Android Keystore que so funciona depois da
 *   digital/rosto (setUserAuthenticationRequired). Sem biometria, o
 *   Keystore se recusa a decifrar. Se cadastrarem uma digital nova no
 *   aparelho, essa chave morre e volta a pedir a senha.
 * - Sem permissao de internet, sem backup automatico, FLAG_SECURE
 *   (nao aparece em print nem na tela de apps recentes).
 * - Minimizou, trancou: onStop volta pra tela de senha.
 */
public class MainActivity extends Activity {

    // ---------- constantes ----------
    private static final String ARQUIVO_COFRE = "cofre.json";
    private static final String ARQUIVO_BIOMETRIA = "biometria.json";
    private static final String ALIAS_KEYSTORE = "cofre_biometria";
    private static final int ITERACOES_PBKDF2 = 310_000;
    private static final int REQ_EXPORTAR = 1001;
    private static final int REQ_IMPORTAR = 1002;

    private static final int COR_FUNDO = Color.parseColor("#111111");
    private static final int COR_CARD = Color.parseColor("#1C1C1C");
    private static final int COR_BORDA = Color.parseColor("#2E2E2E");
    private static final int COR_TEXTO = Color.parseColor("#F5F5F5");
    private static final int COR_CINZA = Color.parseColor("#9A9A9A");
    private static final int COR_AMARELO = Color.parseColor("#FFCF00");
    private static final int COR_ERRO = Color.parseColor("#FF6B6B");

    // ---------- estado (so na memoria; some ao trancar) ----------
    // Um item guarda VARIOS campos: ex. item "SyncPay" com os campos
    // "client_id" e "client_secret". Formato antigo ({nome, valor}) e
    // migrado na leitura pra um campo so, sem perder nada.
    private static class Campo {
        String rotulo;
        String valor;
        Campo(String rotulo, String valor) { this.rotulo = rotulo; this.valor = valor; }
    }

    private static class Item {
        String nome;
        final List<Campo> campos = new ArrayList<>();
        Item(String nome) { this.nome = nome; }
    }

    private final List<Item> itens = new ArrayList<>();
    private SecretKey chaveCofre;   // chave AES derivada da senha
    private byte[] salCofre;
    private boolean desbloqueado = false;
    // Telas do sistema (biometria, seletor de arquivo) pausam o app;
    // sem esta flag o cofre trancaria no meio do uso delas.
    private boolean ignorarProximaParada = false;

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final Handler handler = new Handler(Looper.getMainLooper());

    // Animacao de entrada (~1s, toque pula).
    private boolean animacaoConcluida = false;
    private Runnable concluirAnimacaoRunnable;

    // ---------- ciclo de vida ----------
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        // Nada de print de tela nem miniatura nos apps recentes.
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE);
        getWindow().setStatusBarColor(COR_FUNDO);
        mostrarAnimacaoEntrada();
    }

    /** Mini animacao de abertura: cadeado surge, "Cofre." sobe, ~1s.
     *  Toque na tela pula direto pra senha/biometria. */
    private void mostrarAnimacaoEntrada() {
        FrameLayout raiz = new FrameLayout(this);
        raiz.setBackgroundColor(COR_FUNDO);

        LinearLayout centro = new LinearLayout(this);
        centro.setOrientation(LinearLayout.VERTICAL);
        centro.setGravity(Gravity.CENTER_HORIZONTAL);
        FrameLayout.LayoutParams paramsCentro = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.WRAP_CONTENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.CENTER);
        centro.setLayoutParams(paramsCentro);

        CadeadoView cadeado = new CadeadoView(this);
        cadeado.setLayoutParams(new LinearLayout.LayoutParams(dp(84), dp(84)));
        centro.addView(cadeado);

        TextView nome = titulo("Cofre.");
        nome.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams paramsNome = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        paramsNome.topMargin = dp(14);
        nome.setLayoutParams(paramsNome);
        centro.addView(nome);

        raiz.addView(centro);
        setContentView(raiz);

        // Estado inicial e animacao (API de animacao de View do framework).
        cadeado.setAlpha(0f);
        cadeado.setScaleX(0.82f);
        cadeado.setScaleY(0.82f);
        nome.setAlpha(0f);
        nome.setTranslationY(dp(22));

        DecelerateInterpolator suave = new DecelerateInterpolator();
        cadeado.animate().alpha(1f).scaleX(1f).scaleY(1f)
                .setDuration(480).setInterpolator(suave).start();
        nome.animate().alpha(1f).translationY(0f)
                .setStartDelay(160).setDuration(480)
                .setInterpolator(suave).start();

        concluirAnimacaoRunnable = this::concluirAnimacaoEntrada;
        handler.postDelayed(concluirAnimacaoRunnable, 1150);
        // Toque pula: nunca trava o uso.
        raiz.setOnTouchListener((v, evento) -> {
            concluirAnimacaoEntrada();
            return true;
        });
    }

    private void concluirAnimacaoEntrada() {
        if (animacaoConcluida) return;
        animacaoConcluida = true;
        if (concluirAnimacaoRunnable != null) {
            handler.removeCallbacks(concluirAnimacaoRunnable);
            concluirAnimacaoRunnable = null;
        }
        if (arquivoCofre().exists()) {
            mostrarTelaDesbloqueio(null);
        } else {
            mostrarTelaCriarSenha();
        }
    }

    /** Cadeado desenhado em codigo: arco + corpo amarelo, buraco preto. */
    private class CadeadoView extends View {
        private final Paint tinta = new Paint(Paint.ANTI_ALIAS_FLAG);

        CadeadoView(Context contexto) {
            super(contexto);
        }

        @Override
        protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            float w = getWidth();
            float h = getHeight();
            float cx = w / 2f;

            // Arco do cadeado (so o contorno, aberto embaixo).
            tinta.setStyle(Paint.Style.STROKE);
            tinta.setStrokeWidth(w * 0.085f);
            tinta.setStrokeCap(Paint.Cap.ROUND);
            tinta.setColor(COR_AMARELO);
            RectF arco = new RectF(cx - w * 0.24f, h * 0.10f,
                    cx + w * 0.24f, h * 0.58f);
            canvas.drawArc(arco, 180f, 180f, false, tinta);

            // Corpo.
            tinta.setStyle(Paint.Style.FILL);
            RectF corpo = new RectF(w * 0.16f, h * 0.42f, w * 0.84f, h * 0.92f);
            canvas.drawRoundRect(corpo, w * 0.09f, w * 0.09f, tinta);

            // Buraco da chave.
            tinta.setColor(COR_FUNDO);
            canvas.drawCircle(cx, h * 0.63f, w * 0.075f, tinta);
            RectF haste = new RectF(cx - w * 0.035f, h * 0.63f,
                    cx + w * 0.035f, h * 0.78f);
            canvas.drawRoundRect(haste, w * 0.035f, w * 0.035f, tinta);
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        ignorarProximaParada = false;
    }

    @Override
    protected void onStop() {
        super.onStop();
        if (desbloqueado && !ignorarProximaParada) {
            trancar();
        }
        ignorarProximaParada = false;
    }

    @Override
    protected void onDestroy() {
        if (concluirAnimacaoRunnable != null) {
            handler.removeCallbacks(concluirAnimacaoRunnable);
        }
        executor.shutdownNow();
        super.onDestroy();
    }

    private void trancar() {
        desbloqueado = false;
        chaveCofre = null;
        salCofre = null;
        itens.clear();
        mostrarTelaDesbloqueio(null);
    }

    // ---------- arquivos ----------
    private File arquivoCofre() {
        return new File(getFilesDir(), ARQUIVO_COFRE);
    }

    private File arquivoBiometria() {
        return new File(getFilesDir(), ARQUIVO_BIOMETRIA);
    }

    private String lerArquivo(File f) throws Exception {
        try (FileInputStream in = new FileInputStream(f)) {
            return new String(lerTudo(in), StandardCharsets.UTF_8);
        }
    }

    private void escreverArquivo(File f, String conteudo) throws Exception {
        try (FileOutputStream out = new FileOutputStream(f)) {
            out.write(conteudo.getBytes(StandardCharsets.UTF_8));
        }
    }

    private byte[] lerTudo(InputStream in) throws Exception {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        byte[] tmp = new byte[8192];
        int n;
        while ((n = in.read(tmp)) != -1) {
            buf.write(tmp, 0, n);
        }
        return buf.toByteArray();
    }

    // ---------- criptografia do cofre ----------
    private SecretKey derivarChave(char[] senha, byte[] sal) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(senha, sal, ITERACOES_PBKDF2, 256);
        try {
            SecretKeyFactory fabrica = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            byte[] bytes = fabrica.generateSecret(spec).getEncoded();
            return new SecretKeySpec(bytes, "AES");
        } finally {
            spec.clearPassword();
        }
    }

    private String itensParaJson() throws Exception {
        JSONArray arr = new JSONArray();
        for (Item item : itens) {
            JSONObject obj = new JSONObject();
            obj.put("nome", item.nome);
            JSONArray campos = new JSONArray();
            for (Campo campo : item.campos) {
                JSONObject c = new JSONObject();
                c.put("rotulo", campo.rotulo);
                c.put("valor", campo.valor);
                campos.put(c);
            }
            obj.put("campos", campos);
            arr.put(obj);
        }
        return arr.toString();
    }

    private List<Item> itensDeJson(String json) throws Exception {
        JSONArray arr = new JSONArray(json);
        List<Item> lista = new ArrayList<>();
        for (int i = 0; i < arr.length(); i++) {
            JSONObject obj = arr.getJSONObject(i);
            Item item = new Item(obj.optString("nome", ""));
            JSONArray campos = obj.optJSONArray("campos");
            if (campos != null) {
                // Formato novo: varios campos por item.
                for (int j = 0; j < campos.length(); j++) {
                    JSONObject c = campos.optJSONObject(j);
                    if (c == null) continue;
                    item.campos.add(new Campo(
                            c.optString("rotulo", "valor"),
                            c.optString("valor", "")));
                }
            } else if (obj.has("valor")) {
                // Formato antigo (um valor so, ex. token ja guardado):
                // migra pra um campo chamado "valor", sem perder nada.
                item.campos.add(new Campo("valor", obj.optString("valor", "")));
            }
            lista.add(item);
        }
        return lista;
    }

    /** Cifra os itens atuais e grava o arquivo do cofre. */
    private void salvarCofre() throws Exception {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, chaveCofre, new GCMParameterSpec(128, iv));
        byte[] cifrado = cipher.doFinal(itensParaJson().getBytes(StandardCharsets.UTF_8));
        JSONObject obj = new JSONObject();
        obj.put("versao", 2); // v2: itens com varios campos (v1 migra na leitura)
        obj.put("sal", Base64.encodeToString(salCofre, Base64.NO_WRAP));
        obj.put("iv", Base64.encodeToString(iv, Base64.NO_WRAP));
        obj.put("dados", Base64.encodeToString(cifrado, Base64.NO_WRAP));
        escreverArquivo(arquivoCofre(), obj.toString());
    }

    /** Decifra o JSON de um cofre/backup com a chave dada. Senha errada = excecao. */
    private List<Item> decifrarCofre(String jsonCofre, SecretKey chave) throws Exception {
        JSONObject obj = new JSONObject(jsonCofre);
        byte[] iv = Base64.decode(obj.getString("iv"), Base64.NO_WRAP);
        byte[] cifrado = Base64.decode(obj.getString("dados"), Base64.NO_WRAP);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, chave, new GCMParameterSpec(128, iv));
        byte[] claro = cipher.doFinal(cifrado);
        return itensDeJson(new String(claro, StandardCharsets.UTF_8));
    }

    private byte[] salDoJson(String jsonCofre) throws Exception {
        JSONObject obj = new JSONObject(jsonCofre);
        return Base64.decode(obj.getString("sal"), Base64.NO_WRAP);
    }

    // ---------- biometria (Keystore) ----------
    private boolean biometriaDisponivel() {
        if (Build.VERSION.SDK_INT < 28) return false; // BiometricPrompt nasceu na API 28
        if (Build.VERSION.SDK_INT >= 29) {
            BiometricManager bm = getSystemService(BiometricManager.class);
            return bm != null && bm.canAuthenticate() == BiometricManager.BIOMETRIC_SUCCESS;
        }
        return true; // API 28: tenta; se nao tiver digital, o prompt avisa
    }

    private boolean biometriaAtivada() {
        return arquivoBiometria().exists();
    }

    private SecretKey chaveKeystore(boolean criarSeFaltar) throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(ALIAS_KEYSTORE)) {
            return (SecretKey) ks.getKey(ALIAS_KEYSTORE, null);
        }
        if (!criarSeFaltar) return null;
        KeyGenerator gerador = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        gerador.init(new KeyGenParameterSpec.Builder(ALIAS_KEYSTORE,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                // O coracao da coisa: a chave so funciona apos biometria.
                .setUserAuthenticationRequired(true)
                // Digital nova cadastrada = chave invalidada.
                .setInvalidatedByBiometricEnrollment(true)
                .build());
        return gerador.generateKey();
    }

    private void apagarBiometria() {
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            if (ks.containsAlias(ALIAS_KEYSTORE)) ks.deleteEntry(ALIAS_KEYSTORE);
        } catch (Exception ignorado) {
            // Se nao der pra apagar do Keystore, apagar o arquivo ja desativa.
        }
        arquivoBiometria().delete();
    }

    private interface AcaoBiometria {
        void sucesso(Cipher cipher);
        void erro(String mensagem);
    }

    private void pedirBiometria(String titulo, String subtitulo, Cipher cipher,
                                String textoNegativo, AcaoBiometria acao) {
        ignorarProximaParada = true;
        // API do framework (android.hardware.biometrics, API 28+):
        // Builder + CancellationSignal + executor + callback.
        BiometricPrompt prompt = new BiometricPrompt.Builder(this)
                .setTitle(titulo)
                .setSubtitle(subtitulo)
                .setNegativeButton(textoNegativo, getMainExecutor(),
                        (dialog, which) -> acao.erro(null))
                .build();
        BiometricPrompt.AuthenticationCallback callback =
                new BiometricPrompt.AuthenticationCallback() {
                    @Override
                    public void onAuthenticationSucceeded(
                            BiometricPrompt.AuthenticationResult resultado) {
                        Cipher c = resultado.getCryptoObject() != null
                                ? resultado.getCryptoObject().getCipher() : null;
                        acao.sucesso(c);
                    }

                    @Override
                    public void onAuthenticationError(int codigo, CharSequence mensagem) {
                        // 10 = usuario cancelou, 13 = tocou no botao negativo
                        if (codigo == 10 || codigo == 13) {
                            acao.erro(null);
                        } else {
                            acao.erro(mensagem.toString());
                        }
                    }
                };
        if (cipher != null) {
            prompt.authenticate(new BiometricPrompt.CryptoObject(cipher),
                    new android.os.CancellationSignal(), getMainExecutor(), callback);
        } else {
            prompt.authenticate(new android.os.CancellationSignal(),
                    getMainExecutor(), callback);
        }
    }

    /** Ativa: guarda a chave do cofre cifrada pela chave do Keystore. */
    private void ativarBiometria() {
        try {
            apagarBiometria(); // comeca limpo, ligado as digitais atuais
            SecretKey chaveKs = chaveKeystore(true);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, chaveKs);
            pedirBiometria("Ativar biometria",
                    "Confirma com a digital pra ligar o desbloqueio rápido",
                    cipher, "Cancelar", new AcaoBiometria() {
                        @Override
                        public void sucesso(Cipher c) {
                            try {
                                byte[] cifrado = c.doFinal(chaveCofre.getEncoded());
                                JSONObject obj = new JSONObject();
                                obj.put("iv", Base64.encodeToString(c.getIV(), Base64.NO_WRAP));
                                obj.put("dados", Base64.encodeToString(cifrado, Base64.NO_WRAP));
                                escreverArquivo(arquivoBiometria(), obj.toString());
                                Toast.makeText(MainActivity.this,
                                        "Biometria ativada ✓", Toast.LENGTH_SHORT).show();
                                mostrarTelaCofre();
                            } catch (Exception e) {
                                Toast.makeText(MainActivity.this,
                                        "Não deu pra ativar a biometria.",
                                        Toast.LENGTH_LONG).show();
                            }
                        }

                        @Override
                        public void erro(String mensagem) {
                            if (mensagem != null) {
                                Toast.makeText(MainActivity.this, mensagem,
                                        Toast.LENGTH_LONG).show();
                            }
                        }
                    });
        } catch (Exception e) {
            Toast.makeText(this, "Não deu pra ativar a biometria neste aparelho.",
                    Toast.LENGTH_LONG).show();
        }
    }

    /** Desbloqueia: a biometria libera a chave do cofre de verdade. */
    private void desbloquearComBiometria() {
        try {
            JSONObject obj = new JSONObject(lerArquivo(arquivoBiometria()));
            byte[] iv = Base64.decode(obj.getString("iv"), Base64.NO_WRAP);
            byte[] cifrado = Base64.decode(obj.getString("dados"), Base64.NO_WRAP);
            SecretKey chaveKs = chaveKeystore(false);
            if (chaveKs == null) throw new IllegalStateException("sem chave");
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, chaveKs, new GCMParameterSpec(128, iv));
            pedirBiometria("Abrir o cofre", "Usa a digital ou o rosto",
                    cipher, "Usar senha", new AcaoBiometria() {
                        @Override
                        public void sucesso(Cipher c) {
                            executor.execute(() -> {
                                try {
                                    byte[] bytesChave = c.doFinal(cifrado);
                                    SecretKey chave = new SecretKeySpec(bytesChave, "AES");
                                    String json = lerArquivo(arquivoCofre());
                                    List<Item> lista = decifrarCofre(json, chave);
                                    byte[] sal = salDoJson(json);
                                    Arrays.fill(bytesChave, (byte) 0);
                                    handler.post(() -> abrirCofre(chave, sal, lista));
                                } catch (Exception e) {
                                    handler.post(() -> mostrarTelaDesbloqueio(
                                            "A biometria não abriu o cofre. Usa a senha."));
                                }
                            });
                        }

                        @Override
                        public void erro(String mensagem) {
                            if (mensagem != null) {
                                mostrarTelaDesbloqueio(mensagem);
                            }
                        }
                    });
        } catch (KeyPermanentlyInvalidatedException e) {
            // Cadastraram digital nova: a chave morreu, como deve ser.
            apagarBiometria();
            mostrarTelaDesbloqueio(
                    "Digital nova detectada: a biometria foi desligada por segurança. "
                            + "Entra com a senha e ativa de novo.");
        } catch (Exception e) {
            apagarBiometria();
            mostrarTelaDesbloqueio("A biometria não está mais válida. Usa a senha.");
        }
    }

    private void abrirCofre(SecretKey chave, byte[] sal, List<Item> lista) {
        chaveCofre = chave;
        salCofre = sal;
        itens.clear();
        itens.addAll(lista);
        desbloqueado = true;
        mostrarTelaCofre();
    }

    // ---------- pecinhas de tela ----------
    private int dp(int valor) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP,
                valor, getResources().getDisplayMetrics());
    }

    private LinearLayout telaBase() {
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(COR_FUNDO);
        scroll.setFillViewport(true);
        LinearLayout raiz = new LinearLayout(this);
        raiz.setOrientation(LinearLayout.VERTICAL);
        raiz.setPadding(dp(20), dp(32), dp(20), dp(40));
        scroll.addView(raiz);
        setContentView(scroll);
        return raiz;
    }

    private TextView titulo(String texto) {
        TextView tv = new TextView(this);
        tv.setText(texto);
        tv.setTextColor(COR_TEXTO);
        tv.setTextSize(30);
        tv.setTypeface(Typeface.DEFAULT_BOLD);
        return tv;
    }

    private TextView texto(String conteudo, int cor, int tamanho) {
        TextView tv = new TextView(this);
        tv.setText(conteudo);
        tv.setTextColor(cor);
        tv.setTextSize(tamanho);
        tv.setLineSpacing(0, 1.35f);
        return tv;
    }

    private void espaco(LinearLayout pai, int alturaDp) {
        View v = new View(this);
        v.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(alturaDp)));
        pai.addView(v);
    }

    private GradientDrawable fundoArredondado(int cor, int corBorda) {
        GradientDrawable fundo = new GradientDrawable();
        fundo.setColor(cor);
        fundo.setCornerRadius(dp(12));
        if (corBorda != 0) fundo.setStroke(dp(1), corBorda);
        return fundo;
    }

    private EditText campo(String dica, boolean senha) {
        EditText et = new EditText(this);
        et.setHint(dica);
        et.setHintTextColor(COR_CINZA);
        et.setTextColor(COR_TEXTO);
        et.setTextSize(16);
        et.setBackground(fundoArredondado(COR_CARD, COR_BORDA));
        et.setPadding(dp(14), dp(13), dp(14), dp(13));
        et.setSingleLine(true);
        if (senha) {
            et.setInputType(InputType.TYPE_CLASS_TEXT
                    | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        }
        if (Build.VERSION.SDK_INT >= 26) {
            et.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        }
        et.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT));
        return et;
    }

    private Button botao(String textoBotao, boolean principal) {
        Button b = new Button(this);
        b.setText(textoBotao);
        b.setTextSize(15);
        b.setAllCaps(false);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setTextColor(principal ? COR_FUNDO : COR_TEXTO);
        b.setBackground(fundoArredondado(
                principal ? COR_AMARELO : Color.parseColor("#262626"),
                principal ? 0 : COR_BORDA));
        b.setPadding(dp(16), dp(12), dp(16), dp(12));
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        b.setLayoutParams(params);
        return b;
    }

    private Button botaoPequeno(String textoBotao, boolean principal) {
        Button b = botao(textoBotao, principal);
        b.setTextSize(13);
        b.setPadding(dp(12), dp(7), dp(12), dp(7));
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        params.setMarginStart(dp(8));
        b.setLayoutParams(params);
        return b;
    }

    private LinearLayout card() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(fundoArredondado(COR_CARD, COR_BORDA));
        card.setPadding(dp(16), dp(14), dp(16), dp(14));
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        params.bottomMargin = dp(12);
        card.setLayoutParams(params);
        return card;
    }

    private String mascara(String valor) {
        if (valor.length() <= 8) return "••••••••";
        return valor.substring(0, 4) + "••••••••" + valor.substring(valor.length() - 4);
    }

    // ---------- tela: criar senha (primeira abertura) ----------
    private void mostrarTelaCriarSenha() {
        LinearLayout raiz = telaBase();
        raiz.addView(titulo("Cofre."));
        espaco(raiz, 6);
        raiz.addView(texto("Suas chaves e tokens, só neste celular. "
                + "Nada sai daqui: o app nem tem permissão de internet.",
                COR_CINZA, 15));
        espaco(raiz, 24);

        EditText senha = campo("Cria uma senha pro cofre", true);
        EditText confirma = campo("Confirma a senha", true);
        TextView erro = texto("", COR_ERRO, 14);
        Button criar = botao("Criar cofre", true);

        raiz.addView(senha);
        espaco(raiz, 12);
        raiz.addView(confirma);
        espaco(raiz, 8);
        raiz.addView(erro);
        espaco(raiz, 8);
        raiz.addView(criar);
        espaco(raiz, 20);
        raiz.addView(texto("⚠️ Se esquecer a senha, não tem como recuperar. "
                + "É assim que tem que ser: sem a senha, ninguém abre — nem eu, nem você.",
                Color.parseColor("#FFE27A"), 14));

        criar.setOnClickListener(v -> {
            String s1 = senha.getText().toString();
            String s2 = confirma.getText().toString();
            if (s1.length() < 6) {
                erro.setText("Senha com pelo menos 6 caracteres.");
                return;
            }
            if (!s1.equals(s2)) {
                erro.setText("As senhas não batem.");
                return;
            }
            criar.setEnabled(false);
            erro.setTextColor(COR_CINZA);
            erro.setText("Criando o cofre...");
            executor.execute(() -> {
                try {
                    byte[] sal = new byte[16];
                    new SecureRandom().nextBytes(sal);
                    SecretKey chave = derivarChave(s1.toCharArray(), sal);
                    handler.post(() -> {
                        chaveCofre = chave;
                        salCofre = sal;
                        itens.clear();
                        try {
                            salvarCofre();
                            desbloqueado = true;
                            mostrarTelaCofre();
                            oferecerBiometria();
                        } catch (Exception e) {
                            erro.setTextColor(COR_ERRO);
                            erro.setText("Não deu pra criar o cofre neste aparelho.");
                            criar.setEnabled(true);
                        }
                    });
                } catch (Exception e) {
                    handler.post(() -> {
                        erro.setTextColor(COR_ERRO);
                        erro.setText("Não deu pra criar o cofre neste aparelho.");
                        criar.setEnabled(true);
                    });
                }
            });
        });
    }

    private void oferecerBiometria() {
        if (!biometriaDisponivel() || biometriaAtivada()) return;
        new AlertDialog.Builder(this)
                .setTitle("Desbloquear com a digital?")
                .setMessage("A biometria libera a chave do cofre de verdade "
                        + "(fica guardada no cofre de chaves do Android). "
                        + "A senha continua valendo como reserva.")
                .setPositiveButton("Ativar", (d, w) -> ativarBiometria())
                .setNegativeButton("Agora não", null)
                .show();
    }

    // ---------- tela: desbloqueio ----------
    private void mostrarTelaDesbloqueio(String mensagemErro) {
        LinearLayout raiz = telaBase();
        raiz.addView(titulo("Cofre."));
        espaco(raiz, 6);
        raiz.addView(texto("Trancado. Suas chaves estão criptografadas neste celular.",
                COR_CINZA, 15));
        espaco(raiz, 24);

        EditText senha = campo("Senha do cofre", true);
        TextView erro = texto(mensagemErro != null ? mensagemErro : "", COR_ERRO, 14);
        Button abrir = botao("Abrir cofre", true);

        raiz.addView(senha);
        espaco(raiz, 8);
        raiz.addView(erro);
        espaco(raiz, 8);
        raiz.addView(abrir);

        if (biometriaAtivada() && biometriaDisponivel()) {
            espaco(raiz, 12);
            Button digital = botao("Usar digital / rosto", false);
            digital.setOnClickListener(v -> desbloquearComBiometria());
            raiz.addView(digital);
        }

        abrir.setOnClickListener(v -> {
            String s = senha.getText().toString();
            if (s.isEmpty()) {
                erro.setText("Digita a senha.");
                return;
            }
            abrir.setEnabled(false);
            erro.setTextColor(COR_CINZA);
            erro.setText("Abrindo...");
            executor.execute(() -> {
                try {
                    String json = lerArquivo(arquivoCofre());
                    byte[] sal = salDoJson(json);
                    SecretKey chave = derivarChave(s.toCharArray(), sal);
                    List<Item> lista = decifrarCofre(json, chave);
                    handler.post(() -> abrirCofre(chave, sal, lista));
                } catch (Exception e) {
                    handler.post(() -> {
                        erro.setTextColor(COR_ERRO);
                        erro.setText("Senha errada.");
                        abrir.setEnabled(true);
                    });
                }
            });
        });
    }

    // ---------- tela: cofre aberto ----------
    private void mostrarTelaCofre() {
        LinearLayout raiz = telaBase();

        LinearLayout topo = new LinearLayout(this);
        topo.setOrientation(LinearLayout.HORIZONTAL);
        topo.setGravity(Gravity.CENTER_VERTICAL);
        TextView titulo = titulo("Cofre.");
        titulo.setLayoutParams(new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        topo.addView(titulo);
        Button trancar = botaoPequeno("Trancar", false);
        trancar.setOnClickListener(v -> trancar());
        topo.addView(trancar);
        raiz.addView(topo);
        espaco(raiz, 16);

        EditText busca = campo("Buscar...", false);
        raiz.addView(busca);
        espaco(raiz, 16);

        LinearLayout lista = new LinearLayout(this);
        lista.setOrientation(LinearLayout.VERTICAL);
        raiz.addView(lista);
        montarLista(lista, "");
        busca.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int a, int b, int c) {}
            @Override public void onTextChanged(CharSequence s, int a, int b, int c) {}
            @Override public void afterTextChanged(Editable s) {
                montarLista(lista, s.toString().trim().toLowerCase());
            }
        });

        espaco(raiz, 8);
        Button novoItem = botao("+ Novo item", true);
        novoItem.setOnClickListener(v -> mostrarTelaEditor(null));
        raiz.addView(novoItem);
        espaco(raiz, 12);

        // Biometria: ativar/desativar
        if (biometriaDisponivel()) {
            LinearLayout bio = card();
            if (biometriaAtivada()) {
                bio.addView(texto("Biometria ativada ✓", COR_TEXTO, 15));
                espaco(bio, 6);
                bio.addView(texto("A digital/rosto abre o cofre. A senha continua "
                        + "valendo como reserva.", COR_CINZA, 13));
                espaco(bio, 10);
                Button desativar = botao("Desativar biometria", false);
                desativar.setOnClickListener(v -> {
                    apagarBiometria();
                    Toast.makeText(this, "Biometria desativada.", Toast.LENGTH_SHORT).show();
                    mostrarTelaCofre();
                });
                bio.addView(desativar);
            } else {
                bio.addView(texto("Desbloqueio rápido", COR_TEXTO, 15));
                espaco(bio, 6);
                bio.addView(texto("Ativa a digital/rosto pra abrir sem digitar a senha "
                        + "toda vez.", COR_CINZA, 13));
                espaco(bio, 10);
                Button ativar = botao("Ativar biometria", false);
                ativar.setOnClickListener(v -> ativarBiometria());
                bio.addView(ativar);
            }
            raiz.addView(bio);
        }

        // Backup
        LinearLayout backup = card();
        backup.addView(texto("Backup", COR_TEXTO, 15));
        espaco(backup, 6);
        backup.addView(texto("Exporta uma cópia criptografada (mesma senha) pra guardar "
                + "em outro lugar. Importar substitui o que está aqui.",
                COR_CINZA, 13));
        espaco(backup, 10);
        LinearLayout botoesBackup = new LinearLayout(this);
        botoesBackup.setOrientation(LinearLayout.HORIZONTAL);
        Button exportar = botao("Exportar", false);
        exportar.setLayoutParams(new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        Button importar = botao("Importar", false);
        LinearLayout.LayoutParams paramsImportar = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        paramsImportar.setMarginStart(dp(10));
        importar.setLayoutParams(paramsImportar);
        botoesBackup.addView(exportar);
        botoesBackup.addView(importar);
        backup.addView(botoesBackup);
        raiz.addView(backup);

        exportar.setOnClickListener(v -> {
            ignorarProximaParada = true;
            Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            intent.setType("application/json");
            intent.putExtra(Intent.EXTRA_TITLE, "cofre-backup.json");
            startActivityForResult(intent, REQ_EXPORTAR);
        });
        importar.setOnClickListener(v -> {
            ignorarProximaParada = true;
            Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            intent.setType("*/*");
            startActivityForResult(intent, REQ_IMPORTAR);
        });
    }

    private boolean itemCombinaBusca(Item item, String termo) {
        if (termo.isEmpty()) return true;
        if (item.nome.toLowerCase().contains(termo)) return true;
        for (Campo campo : item.campos) {
            if (campo.rotulo.toLowerCase().contains(termo)) return true;
        }
        return false;
    }

    private void montarLista(LinearLayout lista, String termo) {
        lista.removeAllViews();
        boolean algum = false;
        for (Item item : itens) {
            if (!itemCombinaBusca(item, termo)) continue;
            algum = true;
            LinearLayout card = card();
            TextView nome = texto(item.nome, COR_TEXTO, 16);
            nome.setTypeface(Typeface.DEFAULT_BOLD);
            card.addView(nome);
            int qtd = item.campos.size();
            card.addView(texto(qtd == 1 ? "1 campo" : qtd + " campos",
                    COR_CINZA, 12));
            for (Campo campo : item.campos) {
                TextView linha = texto(campo.rotulo + "  " + mascara(campo.valor),
                        COR_CINZA, 13);
                linha.setTypeface(Typeface.MONOSPACE);
                card.addView(linha);
            }
            espaco(card, 10);

            LinearLayout acoes = new LinearLayout(this);
            acoes.setOrientation(LinearLayout.HORIZONTAL);
            acoes.setGravity(Gravity.END);
            if (qtd == 1) {
                // Item de um campo so (ex. token): copiar direto da lista.
                Button copiar = botaoPequeno("Copiar", true);
                Campo unico = item.campos.get(0);
                copiar.setOnClickListener(v -> copiarValor(item, unico));
                acoes.addView(copiar);
            }
            Button abrir = botaoPequeno("Abrir", qtd != 1);
            Button editar = botaoPequeno("Editar", false);
            Button apagar = botaoPequeno("Apagar", false);
            abrir.setOnClickListener(v -> mostrarTelaDetalhe(item));
            editar.setOnClickListener(v -> mostrarTelaEditor(item));
            apagar.setOnClickListener(v -> apagarItem(item));
            acoes.addView(abrir);
            acoes.addView(editar);
            acoes.addView(apagar);
            card.addView(acoes);
            card.setOnClickListener(v -> mostrarTelaDetalhe(item));
            lista.addView(card);
        }
        if (!algum) {
            lista.addView(texto(itens.isEmpty()
                            ? "Nada guardado ainda. Toca em + Novo item."
                            : "Nada com esse nome.",
                    COR_CINZA, 14));
            espaco(lista, 12);
        }
    }

    // ---------- tela: detalhe do item (campos) ----------
    private void mostrarTelaDetalhe(Item item) {
        LinearLayout raiz = telaBase();

        Button voltar = botaoPequeno("‹ Voltar", false);
        voltar.setOnClickListener(v -> mostrarTelaCofre());
        LinearLayout topo = new LinearLayout(this);
        topo.setOrientation(LinearLayout.HORIZONTAL);
        topo.addView(voltar);
        raiz.addView(topo);
        espaco(raiz, 14);

        raiz.addView(titulo(item.nome));
        espaco(raiz, 16);

        for (Campo campo : item.campos) {
            LinearLayout card = card();
            TextView rotulo = texto(campo.rotulo, COR_TEXTO, 15);
            rotulo.setTypeface(Typeface.DEFAULT_BOLD);
            card.addView(rotulo);
            TextView masc = texto(mascara(campo.valor), COR_CINZA, 13);
            masc.setTypeface(Typeface.MONOSPACE);
            card.addView(masc);
            espaco(card, 10);
            LinearLayout acoes = new LinearLayout(this);
            acoes.setOrientation(LinearLayout.HORIZONTAL);
            acoes.setGravity(Gravity.END);
            Button copiar = botaoPequeno("Copiar", true);
            Button ver = botaoPequeno("Ver", false);
            copiar.setOnClickListener(v -> copiarValor(item, campo));
            ver.setOnClickListener(v -> verValor(item, campo));
            acoes.addView(copiar);
            acoes.addView(ver);
            card.addView(acoes);
            raiz.addView(card);
        }

        espaco(raiz, 8);
        Button editar = botao("Editar item", false);
        editar.setOnClickListener(v -> mostrarTelaEditor(item));
        raiz.addView(editar);
        espaco(raiz, 10);
        Button apagar = botao("Apagar item", false);
        apagar.setOnClickListener(v -> apagarItem(item));
        raiz.addView(apagar);
    }

    // ---------- tela: novo item / editar item ----------
    private void mostrarTelaEditor(Item existente) {
        LinearLayout raiz = telaBase();

        Button voltar = botaoPequeno("‹ Voltar", false);
        voltar.setOnClickListener(v -> {
            if (existente != null) mostrarTelaDetalhe(existente);
            else mostrarTelaCofre();
        });
        LinearLayout topo = new LinearLayout(this);
        topo.setOrientation(LinearLayout.HORIZONTAL);
        topo.addView(voltar);
        raiz.addView(topo);
        espaco(raiz, 14);

        raiz.addView(titulo(existente == null ? "Novo item" : "Editar item"));
        espaco(raiz, 6);
        raiz.addView(texto("Um item pode guardar várias informações: "
                + "ex. item \"SyncPay\" com os campos client_id e client_secret.",
                COR_CINZA, 14));
        espaco(raiz, 18);

        EditText nome = campo("Nome do item (ex: SyncPay, Token do bot)", false);
        if (existente != null) nome.setText(existente.nome);
        raiz.addView(nome);
        espaco(raiz, 16);

        // Linhas de campo (rotulo + valor), editaveis e removiveis.
        LinearLayout listaCampos = new LinearLayout(this);
        listaCampos.setOrientation(LinearLayout.VERTICAL);
        raiz.addView(listaCampos);

        List<EditText[]> linhas = new ArrayList<>();
        if (existente != null && !existente.campos.isEmpty()) {
            for (Campo campo : existente.campos) {
                adicionarLinhaCampo(listaCampos, linhas, campo.rotulo, campo.valor);
            }
        } else {
            adicionarLinhaCampo(listaCampos, linhas, "", "");
        }

        Button maisCampo = botao("+ campo", false);
        maisCampo.setOnClickListener(v ->
                adicionarLinhaCampo(listaCampos, linhas, "", ""));
        raiz.addView(maisCampo);
        espaco(raiz, 14);

        Button salvar = botao("Guardar", true);
        salvar.setOnClickListener(v -> {
            String n = nome.getText().toString().trim();
            if (n.isEmpty()) {
                Toast.makeText(this, "Dá um nome pro item.",
                        Toast.LENGTH_SHORT).show();
                return;
            }
            List<Campo> campos = new ArrayList<>();
            for (EditText[] linha : linhas) {
                String rotulo = linha[0].getText().toString().trim();
                String valor = linha[1].getText().toString().trim();
                if (rotulo.isEmpty() && valor.isEmpty()) continue;
                if (valor.isEmpty()) {
                    Toast.makeText(this,
                            "Campo \"" + rotulo + "\" está sem valor.",
                            Toast.LENGTH_SHORT).show();
                    return;
                }
                if (rotulo.isEmpty()) {
                    rotulo = linhas.size() == 1 ? "valor"
                            : "campo " + (campos.size() + 1);
                }
                campos.add(new Campo(rotulo, valor));
            }
            if (campos.isEmpty()) {
                Toast.makeText(this, "Preenche pelo menos um campo.",
                        Toast.LENGTH_SHORT).show();
                return;
            }
            guardarItem(existente, n, campos);
        });
        raiz.addView(salvar);
    }

    private void adicionarLinhaCampo(LinearLayout listaCampos,
                                     List<EditText[]> linhas,
                                     String rotuloInicial, String valorInicial) {
        LinearLayout card = card();
        EditText rotulo = campo("Rótulo (ex: client_id)", false);
        rotulo.setText(rotuloInicial);
        EditText valor = campo("Valor (cola aqui)", false);
        valor.setText(valorInicial);
        valor.setInputType(InputType.TYPE_CLASS_TEXT
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        valor.setTypeface(Typeface.MONOSPACE);
        card.addView(rotulo);
        espaco(card, 10);
        card.addView(valor);
        espaco(card, 10);
        LinearLayout acoes = new LinearLayout(this);
        acoes.setOrientation(LinearLayout.HORIZONTAL);
        acoes.setGravity(Gravity.END);
        Button remover = botaoPequeno("Remover campo", false);
        acoes.addView(remover);
        card.addView(acoes);
        listaCampos.addView(card);

        EditText[] linha = new EditText[]{rotulo, valor};
        linhas.add(linha);
        remover.setOnClickListener(v -> {
            if (linhas.size() <= 1) {
                // Sempre sobra pelo menos um campo: limpa em vez de tirar.
                rotulo.setText("");
                valor.setText("");
                return;
            }
            linhas.remove(linha);
            listaCampos.removeView(card);
        });
    }

    private void guardarItem(Item existente, String nome, List<Campo> campos) {
        // Mesmo nome de outro item: confirma antes de substituir
        // (comportamento antigo de "guardar de novo atualiza").
        Item conflito = null;
        for (Item item : itens) {
            if (item != existente && item.nome.equalsIgnoreCase(nome)) {
                conflito = item;
                break;
            }
        }
        if (conflito != null) {
            Item alvo = conflito;
            new AlertDialog.Builder(this)
                    .setTitle("Já existe \"" + alvo.nome + "\"")
                    .setMessage("Guardar assim substitui os campos do item "
                            + "que já existe. Continuar?")
                    .setPositiveButton("Substituir", (d, w) -> {
                        if (existente != null) itens.remove(existente);
                        alvo.nome = nome;
                        alvo.campos.clear();
                        alvo.campos.addAll(campos);
                        persistirEGuardar("Atualizado ✓");
                    })
                    .setNegativeButton("Cancelar", null)
                    .show();
            return;
        }
        if (existente != null) {
            existente.nome = nome;
            existente.campos.clear();
            existente.campos.addAll(campos);
            persistirEGuardar("Atualizado ✓");
        } else {
            Item novo = new Item(nome);
            novo.campos.addAll(campos);
            itens.add(novo);
            persistirEGuardar("Guardado ✓");
        }
    }

    private void persistirEGuardar(String mensagem) {
        try {
            salvarCofre();
            Toast.makeText(this, mensagem, Toast.LENGTH_SHORT).show();
            mostrarTelaCofre();
        } catch (Exception e) {
            Toast.makeText(this, "Não deu pra guardar.", Toast.LENGTH_LONG).show();
        }
    }

    private void copiarValor(Item item, Campo campo) {
        String rotuloClip = item.nome + " · " + campo.rotulo;
        ClipboardManager clipboard =
                (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        ClipData clip = ClipData.newPlainText(rotuloClip, campo.valor);
        if (Build.VERSION.SDK_INT >= 33) {
            // Marca como sensivel: o Android esconde o conteudo na
            // previa da area de transferencia.
            PersistableBundle extras = new PersistableBundle();
            extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true);
            clip.getDescription().setExtras(extras);
        }
        clipboard.setPrimaryClip(clip);
        Toast.makeText(this, "'" + rotuloClip + "' copiado ✓ (limpa em 1 min)",
                Toast.LENGTH_SHORT).show();
        // Limpa a area de transferencia depois de 1 minuto, se ainda
        // for esta chave que esta la.
        String valorCopiado = campo.valor;
        handler.postDelayed(() -> {
            try {
                ClipData atual = clipboard.getPrimaryClip();
                if (atual != null && atual.getItemCount() > 0
                        && valorCopiado.equals(String.valueOf(
                                atual.getItemAt(0).getText()))) {
                    if (Build.VERSION.SDK_INT >= 28) {
                        clipboard.clearPrimaryClip();
                    } else {
                        clipboard.setPrimaryClip(ClipData.newPlainText("", ""));
                    }
                }
            } catch (Exception ignorado) {
                // Se nao der pra limpar, paciencia: o toast avisou do prazo.
            }
        }, 60_000);
    }

    private void verValor(Item item, Campo campo) {
        String tituloDialogo = item.nome + " · " + campo.rotulo;
        Runnable mostrar = () -> {
            TextView tv = texto(campo.valor, COR_TEXTO, 15);
            tv.setTypeface(Typeface.MONOSPACE);
            tv.setTextIsSelectable(true);
            tv.setPadding(dp(20), dp(16), dp(20), dp(8));
            new AlertDialog.Builder(this)
                    .setTitle(tituloDialogo)
                    .setView(tv)
                    .setPositiveButton("Fechar", null)
                    .show();
        };
        if (biometriaAtivada() && biometriaDisponivel()) {
            pedirBiometria("Mostrar a chave", tituloDialogo, null, "Cancelar",
                    new AcaoBiometria() {
                        @Override public void sucesso(Cipher c) { mostrar.run(); }
                        @Override public void erro(String mensagem) {
                            if (mensagem != null) {
                                Toast.makeText(MainActivity.this, mensagem,
                                        Toast.LENGTH_LONG).show();
                            }
                        }
                    });
        } else {
            mostrar.run();
        }
    }

    private void apagarItem(Item item) {
        new AlertDialog.Builder(this)
                .setTitle("Apagar do cofre?")
                .setMessage("'" + item.nome + "' sai do cofre pra sempre.")
                .setPositiveButton("Apagar", (d, w) -> {
                    itens.remove(item);
                    try {
                        salvarCofre();
                        Toast.makeText(this, "Apagado ✓", Toast.LENGTH_SHORT).show();
                        mostrarTelaCofre();
                    } catch (Exception e) {
                        Toast.makeText(this, "Não deu pra apagar.",
                                Toast.LENGTH_LONG).show();
                    }
                })
                .setNegativeButton("Cancelar", null)
                .show();
    }

    // ---------- backup (seletor de arquivos do Android) ----------
    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (resultCode != RESULT_OK || data == null || data.getData() == null) return;
        Uri uri = data.getData();
        if (requestCode == REQ_EXPORTAR) {
            executor.execute(() -> {
                try (OutputStream out = getContentResolver().openOutputStream(uri)) {
                    out.write(lerArquivo(arquivoCofre()).getBytes(StandardCharsets.UTF_8));
                    handler.post(() -> Toast.makeText(this,
                            "Backup exportado ✓ (criptografado, mesma senha)",
                            Toast.LENGTH_LONG).show());
                } catch (Exception e) {
                    handler.post(() -> Toast.makeText(this,
                            "Não deu pra exportar.", Toast.LENGTH_LONG).show());
                }
            });
        } else if (requestCode == REQ_IMPORTAR) {
            executor.execute(() -> {
                try (InputStream in = getContentResolver().openInputStream(uri)) {
                    String json = new String(lerTudo(in), StandardCharsets.UTF_8);
                    // Confere o formato antes de pedir a senha.
                    JSONObject obj = new JSONObject(json);
                    obj.getString("sal");
                    obj.getString("iv");
                    obj.getString("dados");
                    handler.post(() -> pedirSenhaDoBackup(json));
                } catch (Exception e) {
                    handler.post(() -> Toast.makeText(this,
                            "Esse arquivo não é um backup do Cofre.",
                            Toast.LENGTH_LONG).show());
                }
            });
        }
    }

    private void pedirSenhaDoBackup(String jsonBackup) {
        EditText senha = campo("Senha do backup", true);
        LinearLayout caixa = new LinearLayout(this);
        caixa.setOrientation(LinearLayout.VERTICAL);
        caixa.setPadding(dp(20), dp(12), dp(20), 0);
        caixa.addView(senha);
        new AlertDialog.Builder(this)
                .setTitle("Importar backup")
                .setMessage("Digita a senha desse backup. O conteúdo dele "
                        + "substitui o que está no cofre agora.")
                .setView(caixa)
                .setPositiveButton("Importar", (d, w) -> {
                    String s = senha.getText().toString();
                    executor.execute(() -> {
                        try {
                            byte[] sal = salDoJson(jsonBackup);
                            SecretKey chave = derivarChave(s.toCharArray(), sal);
                            List<Item> lista = decifrarCofre(jsonBackup, chave);
                            handler.post(() -> {
                                itens.clear();
                                itens.addAll(lista);
                                try {
                                    salvarCofre(); // regrava com a senha atual
                                    Toast.makeText(this, "Backup importado ✓",
                                            Toast.LENGTH_SHORT).show();
                                    mostrarTelaCofre();
                                } catch (Exception e) {
                                    Toast.makeText(this, "Não deu pra importar.",
                                            Toast.LENGTH_LONG).show();
                                }
                            });
                        } catch (Exception e) {
                            handler.post(() -> Toast.makeText(this,
                                    "Senha do backup errada.", Toast.LENGTH_LONG).show());
                        }
                    });
                })
                .setNegativeButton("Cancelar", null)
                .show();
    }
}
