#pragma once

#include <QDialog>
#include <QListWidget>
#include <QMenu>
#include <QPlainTextEdit>

#include "3rdparty/qv2ray/v2/ui/QvAutoCompleteTextEdit.hpp"
#include "main/NekoRay.hpp"

QT_BEGIN_NAMESPACE
namespace Ui {
    class DialogManageRoutes;
}
QT_END_NAMESPACE

class DialogManageRoutes : public QDialog {
    Q_OBJECT

public:
    explicit DialogManageRoutes(QWidget *parent = nullptr);

    ~DialogManageRoutes() override;

private:
    Ui::DialogManageRoutes *ui;

    struct {
        QString custom_route;
        QString custom_route_global;
    } CACHE;

    QMenu *builtInSchemesMenu;
    // mod42: IP/Domain routing checkable lists (like app lists)
    QListWidget *directDomainList = nullptr;
    QListWidget *proxyDomainList = nullptr;
    QListWidget *blockDomainList = nullptr;
    QListWidget *directIPList = nullptr;
    QListWidget *blockIPList = nullptr;
    QListWidget *proxyIPList = nullptr;
    // mod7: app/process routing entry lists (checkable rows)
    QListWidget *appProxyList = nullptr;
    QListWidget *appDirectList = nullptr;
    QListWidget *appBlockList = nullptr;
    //
    NekoRay::Routing routing_cn_lan = NekoRay::Routing(1);
    NekoRay::Routing routing_global = NekoRay::Routing(0);
    //
    QString title_base;
    QString active_routing;

public slots:

    void accept() override;

    QList<QAction *> getBuiltInSchemes();

    QAction *schemeToAction(const QString &name, const NekoRay::Routing &scheme);

    void SetRouteConfig(const NekoRay::Routing &conf);

    void on_load_save_clicked();

    void on_queryStrategy_clicked();
};
