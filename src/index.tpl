<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy"
        content="default-src 'none'; script-src 'self'; style-src 'self';
                 img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'">
  <title>Ранжир — приоритизация уязвимостей</title>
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
          Очередь
        </button>
        <button data-view="compare">
          <svg class="icon" aria-hidden="true"><use href="#iChartNoAxesColumn"></use></svg>
          Сравнение
        </button>
        <button data-view="rules">
          <svg class="icon" aria-hidden="true"><use href="#iBookOpen"></use></svg>
          Правила
        </button>
      </nav>

      <div class="right tools">
        <span id="mode"></span>
        <button class="btn" data-action="import">
          <svg class="icon" aria-hidden="true"><use href="#iUpload"></use></svg>
          Загрузить CSV
        </button>
      </div>
    </div>
  </header>

  <main class="wrap">
    <section class="pagehead" hidden>
      <h1 id="page-title"></h1>

      <div class="tools">
        <label class="picker">
          <svg class="icon" aria-hidden="true"><use href="#iBuilding2"></use></svg>
          <select id="client" aria-label="Фильтр по клиенту"></select>
          <svg class="icon" aria-hidden="true"><use href="#iChevronDown"></use></svg>
        </label>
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
