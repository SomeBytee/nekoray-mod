#include "dialog_first_setup.h"
#include "ui_dialog_first_setup.h"

#include "main/NekoRay.hpp"
#include "main/GuiUtils.hpp"

DialogFirstSetup::DialogFirstSetup(QWidget *parent) : QDialog(parent), ui(new Ui::DialogFirstSetup) {
    ui->setupUi(this);
    // mod4: V2Ray is the predefined default core
    ui->v2ray->setDefault(true);
    ui->v2ray->setFocus();
    MakeDialogResizableScrollable(this, "first-setup");
}

DialogFirstSetup::~DialogFirstSetup() {
    delete ui;
}

void DialogFirstSetup::onButtonClicked() {
    auto s = sender();
    if (s == ui->v2ray) {
        NekoRay::coreType = NekoRay::CoreType::V2RAY;
    } else if (s == ui->singbox) {
        NekoRay::coreType = NekoRay::CoreType::SING_BOX;
    }
    done(0);
}
