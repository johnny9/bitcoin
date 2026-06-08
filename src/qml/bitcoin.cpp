// Copyright (c) 2021-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <qml/bitcoin.h>

#include <QGuiApplication>

int QmlGuiMain(int argc, char* argv[])
{
    QGuiApplication app(argc, argv);
    return app.exec();
}
