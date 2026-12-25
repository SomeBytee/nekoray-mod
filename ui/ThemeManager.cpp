#include <QStyle>
#include <QApplication>
#include <QStyleFactory>

#include "ThemeManager.hpp"

ThemeManager *themeManager = new ThemeManager;

extern QString ReadFileText(const QString &path);

// mod6: corrective rules appended after the bundled feiyangqingyun
// QSS themes (flatgray/lightblue/blacksoft) only. Those themes set
// ".QPushButton,.QToolButton{padding:5px;min-height:15px}", which
// leaves almost no slack around button text once Windows font
// metrics are applied, and Qt's stylesheet polish writes the QSS
// min-height into each widget (wiping minimum heights set in code).
// Give text controls a content box that always fits the label with
// margin. Colors/borders of the themes are untouched. The top-bar
// tool buttons get their own stronger rule in res/neko.css, which
// is appended after every theme (including System).
static const char *kBundledThemeFixCss = R"CSS(
.QPushButton {
    padding: 5px 12px;
    min-height: 22px;
}
QCheckBox, QRadioButton {
    spacing: 6px;
    min-height: 20px;
}
QTabBar::tab {
    padding: 5px 10px;
    min-height: 20px;
}
QHeaderView::section {
    padding: 4px 6px;
    min-height: 20px;
}
.QGroupBox {
    margin-top: 3ex;
    padding-top: 6px;
}
)CSS";

void ThemeManager::ApplyTheme(const QString &theme) {
    if (system_style_name.isEmpty()) {
        system_style_name = qApp->style()->objectName();
    }
    if (applied && current_theme == theme) {
        return;
    }

    bool ok;
    auto themeId = theme.toInt(&ok);
    QString qss;
    bool bundledQssTheme = false;

    if (ok) {
        // System & Built-in
        if (themeId != 0) {
            QString path;
            switch (themeId) {
                case 1:
                    path = ":/themes/feiyangqingyun/qss/flatgray.css";
                    break;
                case 2:
                    path = ":/themes/feiyangqingyun/qss/lightblue.css";
                    break;
                case 3:
                    path = ":/themes/feiyangqingyun/qss/blacksoft.css";
                    break;
                default:
                    return;
            }
            qss = ReadFileText(path).replace(":/qss/", ":/themes/feiyangqingyun/qss/");
            bundledQssTheme = true;
        }

        auto system_style = QStyleFactory::create(system_style_name);
        if (themeId == 0) {
            // system theme
            qApp->setPalette(system_style->standardPalette());
            qApp->setStyle(system_style);
        } else {
            // feiyangqingyun theme; palette color is the first
            // "QPalette{background:#xxxxxx;}" value in the file.
            QString paletteColor = qss.mid(20, 7);
            qApp->setPalette(QPalette(paletteColor));
            // Stylesheet themes draw on top of the system style.
            qApp->setStyle(system_style);
        }
    } else {
        // QStyleFactory
        const auto &_style = QStyleFactory::create(theme);
        if (_style == nullptr) {
            return;
        }
        qApp->setPalette(_style->standardPalette());
        qApp->setStyle(_style);
    }

    // mod6: set the stylesheet exactly once, corrective rules last
    // so they win. Previously neko.css was appended to whatever was
    // already set on every call (duplicating it), and a live theme
    // switch left widgets sized for the previous theme.
    QString styleSheet = qss;
    if (bundledQssTheme) {
        styleSheet += "\n";
        styleSheet += kBundledThemeFixCss;
    }
    styleSheet += "\n";
    styleSheet += ReadFileText(":/neko/neko.css");
    qApp->setStyleSheet(styleSheet);

    current_theme = theme;
    applied = true;
}
