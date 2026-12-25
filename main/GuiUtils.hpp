#pragma once

#ifdef Q_OS_WIN
#include "sys/windows/guihelper.h"
#endif

// Dialogs

#define Dialog_DialogBasicSettings "DialogBasicSettings"
#define Dialog_DialogEditProfile "DialogEditProfile"
#define Dialog_DialogManageGroups "DialogManageGroups"
#define Dialog_DialogManageRoutes "DialogManageRoutes"

// Utils

#define QRegExpValidator_Number new QRegularExpressionValidator(QRegularExpression("^[0-9]+$"), this)

// NekoRay Save&Load

#define P_C_LOAD_STRING(a) CACHE.a = bean->a;
#define P_C_SAVE_STRING(a) bean->a = CACHE.a;
#define D_C_LOAD_STRING(a) CACHE.a = NekoRay::dataStore->a;
#define D_C_SAVE_STRING(a) NekoRay::dataStore->a = CACHE.a;

#define P_LOAD_STRING(a) ui->a->setText(bean->a);
#define P_SAVE_STRING(a) bean->a = ui->a->text();
#define P_SAVE_STRING_QTEXTEDIT(a) bean->a = ui->a->toPlainText();
#define D_LOAD_STRING(a) ui->a->setText(NekoRay::dataStore->a);
#define D_SAVE_STRING(a) NekoRay::dataStore->a = ui->a->text();
#define D_SAVE_STRING_QTEXTEDIT(a) NekoRay::dataStore->a = ui->a->toPlainText();
#define P_LOAD_INT(a)                    \
    ui->a->setText(Int2String(bean->a)); \
    ui->a->setValidator(QRegExpValidator_Number);
#define P_SAVE_INT(a) bean->a = ui->a->text().toInt();
#define D_LOAD_INT(a)                                  \
    ui->a->setText(Int2String(NekoRay::dataStore->a)); \
    ui->a->setValidator(QRegExpValidator_Number);
#define D_SAVE_INT(a) NekoRay::dataStore->a = ui->a->text().toInt();
#define P_LOAD_COMBO_STR(a) ui->a->setCurrentText(bean->a);
#define P_SAVE_COMBO_STR(a) bean->a = ui->a->currentText();
#define P_LOAD_COMBO_INT(a) ui->a->setCurrentIndex(bean->a);
#define P_SAVE_COMBO_INT(a) bean->a = ui->a->currentIndex();
#define D_LOAD_BOOL(a) ui->a->setChecked(NekoRay::dataStore->a);
#define D_SAVE_BOOL(a) NekoRay::dataStore->a = ui->a->isChecked();
#define P_LOAD_BOOL(a) ui->a->setChecked(bean->a);
#define P_SAVE_BOOL(a) bean->a = ui->a->isChecked();

#define D_LOAD_INT_ENABLE(i, e)                             \
    if (NekoRay::dataStore->i > 0) {                        \
        ui->e->setChecked(true);                            \
        ui->i->setText(Int2String(NekoRay::dataStore->i));  \
    } else {                                                \
        ui->e->setChecked(false);                           \
        ui->i->setText(Int2String(-NekoRay::dataStore->i)); \
    }                                                       \
    ui->i->setValidator(QRegExpValidator_Number);
#define D_SAVE_INT_ENABLE(i, e)                         \
    if (ui->e->isChecked()) {                           \
        NekoRay::dataStore->i = ui->i->text().toInt();  \
    } else {                                            \
        NekoRay::dataStore->i = -ui->i->text().toInt(); \
    }

#define C_EDIT_JSON_ALLOW_EMPTY(a)                                    \
    auto editor = new JsonEditor(QString2QJsonObject(CACHE.a), this); \
    auto result = editor->OpenEditor();                               \
    CACHE.a = QJsonObject2QString(result, true);                      \
    if (result.isEmpty()) CACHE.a = "";                               \
    editor->deleteLater();

// System

#define _ACTIVE_THIS_WINDOW_COMMON                                             \
    hide();                                                                    \
    showMinimized();                                                           \
    showNormal();                                                              \
    activateWindow();                                                          \
    setWindowState((windowState() & ~Qt::WindowMinimized) | Qt::WindowActive); \
    raise();

#ifdef Q_OS_WIN
#define ACTIVE_THIS_WINDOW     \
    _ACTIVE_THIS_WINDOW_COMMON \
    Windows_QWidget_SetForegroundWindow(this);
#else
#define ACTIVE_THIS_WINDOW _ACTIVE_THIS_WINDOW_COMMON
#endif

#define ADD_ASTERISK(parent)                                         \
    for (auto label: parent->findChildren<QLabel *>()) {             \
        auto text = label->text();                                   \
        if (!label->toolTip().isEmpty() && !text.endsWith("*")) {    \
            label->setText(text + "*");                              \
        }                                                            \
    }                                                                \
    for (auto checkBox: parent->findChildren<QCheckBox *>()) {       \
        auto text = checkBox->text();                                \
        if (!checkBox->toolTip().isEmpty() && !text.endsWith("*")) { \
            checkBox->setText(text + "*");                           \
        }                                                            \
    }

// mod7: make a settings dialog resizable down to a small size with
// scrolling content, instead of the content's minimum size dictating
// a huge dialog. The dialog's layout moves into a QScrollArea; the
// QDialogButtonBox (OK/Cancel) stays pinned below it. Group boxes
// that only hold small controls become content-height (no giant
// empty stretched boxes); boxes holding lists/text/tables may grow.
// Dialog size is remembered per dialog in config/dialog-sizes.ini.
#include <QCoreApplication>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QGroupBox>
#include <QGuiApplication>
#include <QListWidget>
#include <QPlainTextEdit>
#include <QScreen>
#include <QScrollArea>
#include <QSettings>
#include <QTableWidget>
#include <QTextEdit>
#include <QVBoxLayout>
#include <QGridLayout>
#include <QTabWidget>
#include <functional>

inline void MakeDialogResizableScrollable(QDialog *dialog, const QString &settingsKey) {
    if (dialog == nullptr || dialog->layout() == nullptr) return;
    if (dialog->property("nkr_scrollable").toBool()) return;
    dialog->setProperty("nkr_scrollable", true);

    // Compact: plain group boxes hug their content instead of
    // stretching to fill tall grid rows with empty space.
    for (auto *gb: dialog->findChildren<QGroupBox *>()) {
        bool growable = !gb->findChildren<QListWidget *>().isEmpty() ||
                        !gb->findChildren<QPlainTextEdit *>().isEmpty() ||
                        !gb->findChildren<QTextEdit *>().isEmpty() ||
                        !gb->findChildren<QTableWidget *>().isEmpty();
        if (!growable) {
            auto policy = gb->sizePolicy();
            policy.setVerticalPolicy(QSizePolicy::Maximum);
            gb->setSizePolicy(policy);
        }
    }

    // Compact: vertical layouts without a growable widget (list /
    // text / table / tabs) get a stretch at the end so rows hug the
    // top instead of spreading out with huge empty gaps.
    for (auto *vbox: dialog->findChildren<QVBoxLayout *>()) {
        bool growable = false;
        std::function<bool(QLayout *)> scan = [&](QLayout *layout) {
            for (int i = 0; i < layout->count(); i++) {
                auto *item = layout->itemAt(i);
                if (item->layout() != nullptr && scan(item->layout())) return true;
                auto *w = item->widget();
                if (w != nullptr &&
                    (qobject_cast<QListWidget *>(w) != nullptr ||
                     qobject_cast<QPlainTextEdit *>(w) != nullptr ||
                     qobject_cast<QTextEdit *>(w) != nullptr ||
                     qobject_cast<QTableWidget *>(w) != nullptr ||
                     qobject_cast<QTabWidget *>(w) != nullptr)) {
                    return true;
                }
            }
            return false;
        };
        growable = scan(vbox);
        if (!growable) vbox->addStretch(1);
    }

    // Detach OK/Cancel so it stays visible while content scrolls.
    QDialogButtonBox *buttonBox = nullptr;
    for (auto *bb: dialog->findChildren<QDialogButtonBox *>()) {
        if (bb->parentWidget() != nullptr && bb->parentWidget()->layout() != nullptr) {
            bb->parentWidget()->layout()->removeWidget(bb);
            buttonBox = bb;
            break;
        }
    }

    auto *content = new QWidget(dialog);
    content->setLayout(dialog->layout());
    auto *scroll = new QScrollArea(dialog);
    scroll->setObjectName("nkrDialogScroll");
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setWidgetResizable(true);
    scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAsNeeded);
    scroll->setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
    scroll->setWidget(content);

    auto *outer = new QVBoxLayout(dialog);
    outer->setContentsMargins(6, 6, 6, 6);
    outer->addWidget(scroll, 1);
    if (buttonBox != nullptr) outer->addWidget(buttonBox);

    dialog->setMinimumSize(420, 320);
    dialog->setSizeGripEnabled(true);

    // Default size: content hint capped to a tidy maximum and to the
    // screen; a remembered size wins.
    QSize wanted = content->sizeHint() + QSize(40, 90);
    wanted = wanted.boundedTo(QSize(1100, 620));
    if (auto *screen = QGuiApplication::primaryScreen()) {
        wanted = wanted.boundedTo(screen->availableGeometry().size() * 0.92);
    }
    wanted = wanted.expandedTo(QSize(640, 460));

    auto settingsPath = QCoreApplication::applicationDirPath() + "/config/dialog-sizes.ini";
    QSettings settings(settingsPath, QSettings::IniFormat);
    auto saved = settings.value(settingsKey).toSize();
    if (saved.width() >= 420 && saved.height() >= 320) wanted = saved;
    dialog->resize(wanted);

    QObject::connect(dialog, &QDialog::finished, dialog, [dialog, settingsKey, settingsPath] {
        QDir().mkpath(QCoreApplication::applicationDirPath() + "/config");
        QSettings s(settingsPath, QSettings::IniFormat);
        s.setValue(settingsKey, dialog->size());
    });
}
