<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy"
        content="default-src 'none'; script-src 'self' 'sha256-{{THEME_HASH}}'; style-src 'self';
                 img-src data:; font-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'">
  <title>Ранжир — приоритизация уязвимостей</title>
  <script>{{THEME_INIT}}</script>
  <link rel="stylesheet" href="Ранжир.css">
  <script src="Ранжир.js" defer></script>
</head>
<body>
  <!-- Определения значков загружает Ранжир.js. -->
  <svg class="icon-sprite" aria-hidden="true">
    <defs id="icons"></defs>
  </svg>

  <header>
    <div class="wrap top">
      <button class="logo" data-view="queue" aria-label="Ранжир · на главную">
        <svg viewBox="0 0 38 38" aria-hidden="true">
          <path d="M2 23 19 32 36 23 36 28 19 37 2 28Z"/>
          <path d="M2 15 19 24 36 15 36 20 19 29 2 20Z"/>
          <path d="M2 10 19 1 36 10 19 19Z"/>
          <path d="M19 1 36 10 19 19Z"/>
        </svg>
        Ранжир
      </button>

      <nav aria-label="Разделы">
        <button data-view="queue">
          <svg class="icon" aria-hidden="true"><use href="#iListOrdered"></use></svg>
          Очередь<span aria-hidden="true" class="navline"></span>
        </button>
        <button data-view="compare">
          <svg class="icon" aria-hidden="true"><use href="#iChartNoAxesColumn"></use></svg>
          Сравнение<span aria-hidden="true" class="navline"></span>
        </button>
        <button data-view="rules">
          <svg class="icon" aria-hidden="true"><use href="#iBookOpen"></use></svg>
          Правила<span aria-hidden="true" class="navline"></span>
        </button>
      </nav>

      <div class="right tools">
        <span id="mode"></span>
        <button type="button" class="theme-toggle" id="theme-toggle" aria-pressed="false" aria-label="Тёмная тема" data-hint="Включить тёмную тему">
          <svg class="icon moon" aria-hidden="true" viewBox="0 0 24 24">
            <path d="M20.9 13.2A9.1 9.1 0 0 1 10.8 3.1a9 9 0 1 0 10.1 10.1Z"/>
          </svg>
          <svg class="icon sun" aria-hidden="true" viewBox="0 0 24 24">
            <circle cx="12" cy="12" r="4.3"/>
            <path d="M12 2V4M12 20v2M2 12h2m16 0h2M4.93 4.93l1.42 1.42m11.3 11.3 1.42 1.42M4.93 19.07l1.42-1.42m11.3-11.3 1.42-1.42"/>
          </svg>
        </button>
        <button class="help-button" aria-label="Справка" data-hint="Справка" data-action="guide">
          <svg class="icon" aria-hidden="true"><use href="#iCircleHelp"></use></svg>
        </button>
        <button class="btn upload" data-action="import">
          <svg class="icon" aria-hidden="true"><use href="#iUpload"></use></svg>
          Загрузить CSV
        </button>
      </div>
    </div>
  </header>

  <main class="wrap">
    <section class="pagehead" hidden>
      <h1 id="page-title"></h1>

      <div class="sources">
        <button id="bdu-toggle" class="btn" data-action="bdu" aria-pressed="false">
          <svg class="icon" aria-hidden="true"><use href="#iDatabase"></use></svg>
          <span>БДУ ФСТЭК</span>
        </button>
        <button id="quick-folder" class="btn" data-action="link" aria-label="Подключить папку" hidden>
          <svg class="icon" aria-hidden="true" viewBox="0 0 24 24"><path d="M3 19V6a2 2 0 0 1 2-2h5l2 3h7a2 2 0 0 1 2 2v10a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1Z"/><path d="M9 13h6m-3-3v6"/></svg>
          <span>Подключить папку</span>
        </button>
      </div>
      <div class="tools actions">
        <select id="client" aria-label="Клиент"></select>
        <button class="btn blue" id="export" data-action="export">
          <svg class="icon" aria-hidden="true"><use href="#iDownload"></use></svg>
          Экспорт CSV
        </button>
      </div>
    </section>

    <div id="sourcebar" aria-live="polite">Загрузка данных…</div>

    <!-- Здесь отображается выбранный раздел. -->
    <div id="body"></div>

    <footer>
      <span id="foot"></span>
      <button class="link" data-action="import">
        <svg class="icon" aria-hidden="true"><use href="#iDatabase"></use></svg>
        Управление данными
      </button>
    </footer>
  </main>

  <dialog id="modal" aria-labelledby="modal-title"></dialog>
  <div id="toast" role="status" hidden></div>
  <noscript>Для работы приложения включите JavaScript в браузере.</noscript>
</body>
</html>
