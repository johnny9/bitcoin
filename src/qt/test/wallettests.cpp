// Copyright (c) 2015-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/wallettests.h>
#include <qt/test/util.h>

#include <wallet/coincontrol.h>
#include <interfaces/chain.h>
#include <interfaces/handler.h>
#include <interfaces/node.h>
#include <key_io.h>
#include <qt/bitcoinamountfield.h>
#include <qt/bitcoinunits.h>
#include <qt/clientmodel.h>
#include <qt/optionsmodel.h>
#include <qt/overviewpage.h>
#include <qt/platformstyle.h>
#include <qt/prunedhistoryrecoverybanner.h>
#include <qt/prunedhistoryrecoverycontroller.h>
#include <qt/qvalidatedlineedit.h>
#include <qt/receivecoinsdialog.h>
#include <qt/receiverequestdialog.h>
#include <qt/recentrequeststablemodel.h>
#include <qt/sendcoinsdialog.h>
#include <qt/sendcoinsentry.h>
#include <qt/transactiontablemodel.h>
#include <qt/transactionview.h>
#include <qt/walletmodel.h>
#include <qt/walletview.h>
#include <script/solver.h>
#include <test/util/setup_common.h>
#include <util/btcsignals.h>
#include <validation.h>
#include <wallet/imports.h>
#include <wallet/test/util.h>
#include <wallet/scan.h>
#include <wallet/wallet.h>

#include <chrono>
#include <functional>
#include <memory>

#include <QAbstractButton>
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QObject>
#include <QProgressBar>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>
#include <QTextEdit>
#include <QListView>
#include <QDialogButtonBox>

using wallet::AddWallet;
using wallet::CWallet;
using wallet::CreateMockableWalletDatabase;
using wallet::RemoveWallet;
using wallet::WALLET_FLAG_DESCRIPTORS;
using wallet::WALLET_FLAG_DISABLE_PRIVATE_KEYS;
using wallet::WalletContext;
using wallet::WalletDescriptor;
using wallet::WalletRescanReserver;

namespace
{
//! Press "Yes" or "Cancel" buttons in modal send confirmation dialog.
void ConfirmSend(QString* text = nullptr, QMessageBox::StandardButton confirm_type = QMessageBox::Yes)
{
    QTimer::singleShot(0, [text, confirm_type]() {
        for (QWidget* widget : QApplication::topLevelWidgets()) {
            if (widget->inherits("SendConfirmationDialog")) {
                SendConfirmationDialog* dialog = qobject_cast<SendConfirmationDialog*>(widget);
                if (text) *text = dialog->text();
                QAbstractButton* button = dialog->button(confirm_type);
                button->setEnabled(true);
                button->click();
            }
        }
    });
}

//! Send coins to address and return txid.
Txid SendCoins(CWallet& wallet, SendCoinsDialog& sendCoinsDialog, const CTxDestination& address, CAmount amount,
                  QMessageBox::StandardButton confirm_type = QMessageBox::Yes)
{
    QVBoxLayout* entries = sendCoinsDialog.findChild<QVBoxLayout*>("entries");
    SendCoinsEntry* entry = qobject_cast<SendCoinsEntry*>(entries->itemAt(0)->widget());
    entry->findChild<QValidatedLineEdit*>("payTo")->setText(QString::fromStdString(EncodeDestination(address)));
    entry->findChild<BitcoinAmountField*>("payAmount")->setValue(amount);
    Txid txid;
    btcsignals::scoped_connection c(wallet.NotifyTransactionChanged.connect([&txid](const Txid& hash, ChangeType status) {
        if (status == CT_NEW) txid = hash;
    }));
    ConfirmSend(/*text=*/nullptr, confirm_type);
    bool invoked = QMetaObject::invokeMethod(&sendCoinsDialog, "sendButtonClicked", Q_ARG(bool, false));
    assert(invoked);
    return txid;
}

//! Find index of txid in transaction list.
QModelIndex FindTx(const QAbstractItemModel& model, const Txid& txid)
{
    QString hash = QString::fromStdString(txid.ToString());
    int rows = model.rowCount({});
    for (int row = 0; row < rows; ++row) {
        QModelIndex index = model.index(row, 0, {});
        if (model.data(index, TransactionTableModel::TxHashRole) == hash) {
            return index;
        }
    }
    return {};
}

//! Invoke bumpfee on txid and check results.
void BumpFee(TransactionView& view, const Txid& txid, bool expectDisabled, std::string expectError, bool cancel)
{
    QTableView* table = view.findChild<QTableView*>("transactionView");
    QModelIndex index = FindTx(*table->selectionModel()->model(), txid);
    QVERIFY2(index.isValid(), "Could not find BumpFee txid");

    // Select row in table, invoke context menu, and make sure bumpfee action is
    // enabled or disabled as expected.
    QAction* action = view.findChild<QAction*>("bumpFeeAction");
    table->selectionModel()->select(index, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
    action->setEnabled(expectDisabled);
    table->customContextMenuRequested({});
    QCOMPARE(action->isEnabled(), !expectDisabled);

    action->setEnabled(true);
    QString text;
    if (expectError.empty()) {
        ConfirmSend(&text, cancel ? QMessageBox::Cancel : QMessageBox::Yes);
    } else {
        ConfirmMessage(&text, 0ms);
    }
    action->trigger();
    QVERIFY(text.indexOf(QString::fromStdString(expectError)) != -1);
}

void CompareBalance(WalletModel& walletModel, CAmount expected_balance, QLabel* balance_label_to_check)
{
    BitcoinUnit unit = walletModel.getOptionsModel()->getDisplayUnit();
    QString balanceComparison = BitcoinUnits::formatWithUnit(unit, expected_balance, false, BitcoinUnits::SeparatorStyle::ALWAYS);
    QCOMPARE(balance_label_to_check->text().trimmed(), balanceComparison);
}

// Verify the 'useAvailableBalance' functionality. With and without manually selected coins.
// Case 1: No coin control selected coins.
// 'useAvailableBalance' should fill the amount edit box with the total available balance
// Case 2: With coin control selected coins.
// 'useAvailableBalance' should fill the amount edit box with the sum of the selected coins values.
void VerifyUseAvailableBalance(SendCoinsDialog& sendCoinsDialog, const WalletModel& walletModel)
{
    // Verify first entry amount and "useAvailableBalance" button
    QVBoxLayout* entries = sendCoinsDialog.findChild<QVBoxLayout*>("entries");
    QVERIFY(entries->count() == 1); // only one entry
    SendCoinsEntry* send_entry = qobject_cast<SendCoinsEntry*>(entries->itemAt(0)->widget());
    QVERIFY(send_entry->getValue().amount == 0);
    // Now click "useAvailableBalance", check updated balance (the entire wallet balance should be set)
    Q_EMIT send_entry->useAvailableBalance(send_entry);
    QVERIFY(send_entry->getValue().amount == walletModel.getCachedBalance().balance);

    // Now manually select two coins and click on "useAvailableBalance". Then check updated balance
    // (only the sum of the selected coins should be set).
    int COINS_TO_SELECT = 2;
    auto coins = walletModel.wallet().listCoins();
    CAmount sum_selected_coins = 0;
    int selected = 0;
    QVERIFY(coins.size() == 1); // context check, coins received only on one destination
    for (const auto& [outpoint, tx_out] : coins.begin()->second) {
        sendCoinsDialog.getCoinControl()->Select(outpoint);
        sum_selected_coins += tx_out.txout.nValue;
        if (++selected == COINS_TO_SELECT) break;
    }
    QVERIFY(selected == COINS_TO_SELECT);

    // Now that we have 2 coins selected, "useAvailableBalance" should update the balance label only with
    // the sum of them.
    Q_EMIT send_entry->useAvailableBalance(send_entry);
    QVERIFY(send_entry->getValue().amount == sum_selected_coins);
}

void SyncUpWallet(const std::shared_ptr<CWallet>& wallet, interfaces::Node& node)
{
    WalletRescanReserver reserver(*wallet);
    reserver.reserve();
    wallet::ScanResult result = wallet->Scanner().Scan(Params().GetConsensus().hashGenesisBlock, /*start_height=*/0, /*max_height=*/{}, reserver, /*save_progress=*/false);
    QCOMPARE(result.status, wallet::ScanResult::SUCCESS);
    QCOMPARE(result.last_scanned_block, WITH_LOCK(node.context()->chainman->GetMutex(), return node.context()->chainman->ActiveChain().Tip()->GetBlockHash()));
    QVERIFY(result.last_failed_block.IsNull());
}

std::shared_ptr<CWallet> SetupDescriptorsWallet(interfaces::Node& node, TestChain100Setup& test, bool watch_only = false)
{
    std::shared_ptr<CWallet> wallet = std::make_shared<CWallet>(node.context()->chain.get(), "", CreateMockableWalletDatabase());
    LOCK(wallet->cs_wallet);
    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    if (watch_only) {
        wallet->SetWalletFlag(WALLET_FLAG_DISABLE_PRIVATE_KEYS);
    } else {
        wallet->SetupDescriptorScriptPubKeyMans();
    }

    // Add the coinbase key
    FlatSigningProvider provider;
    std::string error;
    std::string key_str;
    if (watch_only) {
        key_str = HexStr(test.coinbaseKey.GetPubKey());
    } else {
        key_str = EncodeSecret(test.coinbaseKey);
    }
    auto descs = Parse("combo(" + key_str + ")", provider, error, /* require_checksum=*/ false);
    assert(!descs.empty());
    assert(descs.size() == 1);
    auto& desc = descs.at(0);
    WalletDescriptor w_desc(std::move(desc), 0, 0, 1, 1);
    Assert(wallet->AddWalletDescriptor(w_desc, provider, "", false));
    const PKHash dest{test.coinbaseKey.GetPubKey()};
    wallet->SetAddressBook(dest, "", wallet::AddressPurpose::RECEIVE);
    wallet->SetLastBlockProcessed(105, WITH_LOCK(node.context()->chainman->GetMutex(), return node.context()->chainman->ActiveChain().Tip()->GetBlockHash()));
    SyncUpWallet(wallet, node);
    wallet->SetBroadcastTransactions(true);
    return wallet;
}

struct MiniGUI {
public:
    SendCoinsDialog sendCoinsDialog;
    TransactionView transactionView;
    OptionsModel optionsModel;
    std::unique_ptr<ClientModel> clientModel;
    std::unique_ptr<WalletModel> walletModel;

    MiniGUI(interfaces::Node& node, const PlatformStyle* platformStyle) : sendCoinsDialog(platformStyle), transactionView(platformStyle), optionsModel(node) {
        bilingual_str error;
        QVERIFY(optionsModel.Init(error));
        clientModel = std::make_unique<ClientModel>(node, &optionsModel);
    }

    void initModelForWallet(interfaces::Node& node, const std::shared_ptr<CWallet>& wallet, const PlatformStyle* platformStyle)
    {
        WalletContext& context = *node.walletLoader().context();
        AddWallet(context, wallet);
        walletModel = std::make_unique<WalletModel>(interfaces::MakeWallet(context, wallet), *clientModel, platformStyle);
        RemoveWallet(context, wallet, /* load_on_start= */ std::nullopt);
        sendCoinsDialog.setModel(walletModel.get());
        transactionView.setModel(walletModel.get());
    }

};

//! Simple qt wallet tests.
//
// Test widgets can be debugged interactively calling show() on them and
// manually running the event loop, e.g.:
//
//     sendCoinsDialog.show();
//     QEventLoop().exec();
//
// This also requires overriding the default minimal Qt platform:
//
//     QT_QPA_PLATFORM=xcb     build/bin/test_bitcoin-qt  # Linux
//     QT_QPA_PLATFORM=windows build/bin/test_bitcoin-qt  # Windows
//     QT_QPA_PLATFORM=cocoa   build/bin/test_bitcoin-qt  # macOS
void TestGUI(interfaces::Node& node, const std::shared_ptr<CWallet>& wallet)
{
    // Create widgets for sending coins and listing transactions.
    std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
    MiniGUI mini_gui(node, platformStyle.get());
    mini_gui.initModelForWallet(node, wallet, platformStyle.get());
    WalletModel& walletModel = *mini_gui.walletModel;
    SendCoinsDialog& sendCoinsDialog = mini_gui.sendCoinsDialog;
    TransactionView& transactionView = mini_gui.transactionView;

    // Update walletModel cached balance which will trigger an update for the 'labelBalance' QLabel.
    walletModel.pollBalanceChanged();
    // Check balance in send dialog
    CompareBalance(walletModel, walletModel.wallet().getBalance(), sendCoinsDialog.findChild<QLabel*>("labelBalance"));

    // Check 'UseAvailableBalance' functionality
    VerifyUseAvailableBalance(sendCoinsDialog, walletModel);

    // Send two transactions, and verify they are added to transaction list.
    TransactionTableModel* transactionTableModel = walletModel.getTransactionTableModel();
    QCOMPARE(transactionTableModel->rowCount({}), 105);
    Txid txid1 = SendCoins(*wallet.get(), sendCoinsDialog, PKHash(), 5 * COIN);
    Txid txid2 = SendCoins(*wallet.get(), sendCoinsDialog, PKHash(), 10 * COIN);
    // Transaction table model updates on a QueuedConnection, so process events to ensure it's updated.
    qApp->processEvents();
    QCOMPARE(transactionTableModel->rowCount({}), 107);
    QVERIFY(FindTx(*transactionTableModel, txid1).isValid());
    QVERIFY(FindTx(*transactionTableModel, txid2).isValid());

    // Call bumpfee. Test canceled fullrbf bump, canceled bip-125-rbf bump, passing bump, and then failing bump.
    BumpFee(transactionView, txid1, /*expectDisabled=*/false, /*expectError=*/{}, /*cancel=*/true);
    BumpFee(transactionView, txid2, /*expectDisabled=*/false, /*expectError=*/{}, /*cancel=*/true);
    BumpFee(transactionView, txid2, /*expectDisabled=*/false, /*expectError=*/{}, /*cancel=*/false);
    BumpFee(transactionView, txid2, /*expectDisabled=*/true, /*expectError=*/"already bumped", /*cancel=*/false);

    // Check current balance on OverviewPage
    OverviewPage overviewPage(platformStyle.get());
    overviewPage.setWalletModel(&walletModel);
    walletModel.pollBalanceChanged(); // Manual balance polling update
    CompareBalance(walletModel, walletModel.wallet().getBalance(), overviewPage.findChild<QLabel*>("labelBalance"));

    // Check Request Payment button
    ReceiveCoinsDialog receiveCoinsDialog(platformStyle.get());
    receiveCoinsDialog.setModel(&walletModel);
    RecentRequestsTableModel* requestTableModel = walletModel.getRecentRequestsTableModel();

    // Label input
    QLineEdit* labelInput = receiveCoinsDialog.findChild<QLineEdit*>("reqLabel");
    labelInput->setText("TEST_LABEL_1");

    // Amount input
    BitcoinAmountField* amountInput = receiveCoinsDialog.findChild<BitcoinAmountField*>("reqAmount");
    amountInput->setValue(1);

    // Message input
    QLineEdit* messageInput = receiveCoinsDialog.findChild<QLineEdit*>("reqMessage");
    messageInput->setText("TEST_MESSAGE_1");
    int initialRowCount = requestTableModel->rowCount({});
    QPushButton* requestPaymentButton = receiveCoinsDialog.findChild<QPushButton*>("receiveButton");
    requestPaymentButton->click();
    QString address;
    for (QWidget* widget : QApplication::topLevelWidgets()) {
        if (widget->inherits("ReceiveRequestDialog")) {
            ReceiveRequestDialog* receiveRequestDialog = qobject_cast<ReceiveRequestDialog*>(widget);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("payment_header")->text(), QString("Payment information"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("uri_tag")->text(), QString("URI:"));
            QString uri = receiveRequestDialog->QObject::findChild<QLabel*>("uri_content")->text();
            QCOMPARE(uri.count("bitcoin:"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("address_tag")->text(), QString("Address:"));
            QVERIFY(address.isEmpty());
            address = receiveRequestDialog->QObject::findChild<QLabel*>("address_content")->text();
            QVERIFY(!address.isEmpty());

            QCOMPARE(uri.count("amount=0.00000001"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("amount_tag")->text(), QString("Amount:"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("amount_content")->text(), QString::fromStdString("0.00000001 " + CURRENCY_UNIT));

            QCOMPARE(uri.count("label=TEST_LABEL_1"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("label_tag")->text(), QString("Label:"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("label_content")->text(), QString("TEST_LABEL_1"));

            QCOMPARE(uri.count("message=TEST_MESSAGE_1"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("message_tag")->text(), QString("Message:"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("message_content")->text(), QString("TEST_MESSAGE_1"));
        }
    }

    // Clear button
    QPushButton* clearButton = receiveCoinsDialog.findChild<QPushButton*>("clearButton");
    clearButton->click();
    QCOMPARE(labelInput->text(), QString(""));
    QCOMPARE(amountInput->value(), CAmount(0));
    QCOMPARE(messageInput->text(), QString(""));

    // Check addition to history
    int currentRowCount = requestTableModel->rowCount({});
    QCOMPARE(currentRowCount, initialRowCount+1);

    // Check addition to wallet
    std::vector<std::string> requests = walletModel.wallet().getAddressReceiveRequests();
    QCOMPARE(requests.size(), size_t{1});
    RecentRequestEntry entry;
    SpanReader{MakeByteSpan(requests[0])} >> entry;
    QCOMPARE(entry.nVersion, int{1});
    QCOMPARE(entry.id, int64_t{1});
    QVERIFY(entry.date.isValid());
    QCOMPARE(entry.recipient.address, address);
    QCOMPARE(entry.recipient.label, QString{"TEST_LABEL_1"});
    QCOMPARE(entry.recipient.amount, CAmount{1});
    QCOMPARE(entry.recipient.message, QString{"TEST_MESSAGE_1"});
    QCOMPARE(entry.recipient.sPaymentRequest, std::string{});
    QCOMPARE(entry.recipient.authenticatedMerchant, QString{});

    // Check Remove button
    QTableView* table = receiveCoinsDialog.findChild<QTableView*>("recentRequestsView");
    table->selectRow(currentRowCount-1);
    QPushButton* removeRequestButton = receiveCoinsDialog.findChild<QPushButton*>("removeRequestButton");
    removeRequestButton->click();
    QCOMPARE(requestTableModel->rowCount({}), currentRowCount-1);

    // Check removal from wallet
    QCOMPARE(walletModel.wallet().getAddressReceiveRequests().size(), size_t{0});
}

void TestGUIWatchOnly(interfaces::Node& node, TestChain100Setup& test)
{
    const std::shared_ptr<CWallet>& wallet = SetupDescriptorsWallet(node, test, /*watch_only=*/true);

    // Create widgets and init models
    std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
    MiniGUI mini_gui(node, platformStyle.get());
    mini_gui.initModelForWallet(node, wallet, platformStyle.get());
    WalletModel& walletModel = *mini_gui.walletModel;
    SendCoinsDialog& sendCoinsDialog = mini_gui.sendCoinsDialog;

    // Update walletModel cached balance which will trigger an update for the 'labelBalance' QLabel.
    walletModel.pollBalanceChanged();
    // Check balance in send dialog
    CompareBalance(walletModel, walletModel.wallet().getBalances().balance,
                   sendCoinsDialog.findChild<QLabel*>("labelBalance"));

    // Set change address
    sendCoinsDialog.getCoinControl()->destChange = PKHash{test.coinbaseKey.GetPubKey()};

    // Time to reject "save" PSBT dialog ('SendCoins' locks the main thread until the dialog receives the event).
    QTimer timer;
    timer.setInterval(500);
    QObject::connect(&timer, &QTimer::timeout, [&](){
        for (QWidget* widget : QApplication::topLevelWidgets()) {
            if (widget->inherits("QMessageBox") && widget->objectName().compare("psbt_copied_message") == 0) {
                QMessageBox* dialog = qobject_cast<QMessageBox*>(widget);
                QAbstractButton* button = dialog->button(QMessageBox::Discard);
                button->setEnabled(true);
                button->click();
                timer.stop();
                break;
            }
        }
    });
    timer.start(500);

    // Send tx and verify PSBT copied to the clipboard.
    SendCoins(*wallet.get(), sendCoinsDialog, PKHash(), 5 * COIN, QMessageBox::Save);
    const std::string& psbt_string = QApplication::clipboard()->text().toStdString();
    QVERIFY(!psbt_string.empty());

    // Decode psbt
    std::optional<std::vector<unsigned char>> decoded_psbt = DecodeBase64(psbt_string);
    QVERIFY(decoded_psbt);
    util::Result<PartiallySignedTransaction> psbt = DecodeRawPSBT(MakeByteSpan(*decoded_psbt));
    QVERIFY(psbt);
    QCOMPARE(psbt->GetVersion(), 0);
}

void TestGUI(interfaces::Node& node)
{
    // Set up wallet and chain with 105 blocks (5 mature blocks for spending).
    TestChain100Setup test;
    for (int i = 0; i < 5; ++i) {
        test.CreateAndProcessBlock({}, GetScriptForRawPubKey(test.coinbaseKey.GetPubKey()));
    }
    auto wallet_loader = interfaces::MakeWalletLoader(*test.m_node.chain, *Assert(test.m_node.args));
    test.m_node.wallet_loader = wallet_loader.get();
    node.setContext(&test.m_node);

    // "Full" GUI tests, use descriptor wallet
    const std::shared_ptr<CWallet>& desc_wallet = SetupDescriptorsWallet(node, test);
    TestGUI(node, desc_wallet);

    // Legacy watch-only wallet test
    // Verify PSBT creation.
    TestGUIWatchOnly(node, test);
}

//! Forwarding interfaces::Wallet wrapper overriding only the 5 event-driven
//! pruned history recovery methods so Qt Widgets UI tests exercise the real
//! interfaces::Wallet boundary deterministically.
class TestHistoryRecoveryWallet final : public interfaces::Wallet
{
public:
    explicit TestHistoryRecoveryWallet(std::unique_ptr<interfaces::Wallet> inner)
        : m_inner(std::move(inner)) {}

    std::function<void(TestHistoryRecoveryWallet&)> on_start;
    std::function<void(TestHistoryRecoveryWallet&)> on_retry;
    std::function<void(TestHistoryRecoveryWallet&)> on_cancel;

    interfaces::HistoryRecoveryState state{};
    btcsignals::signal<void(const interfaces::HistoryRecoveryState&)> state_changed;
    int start_calls{0};
    int retry_calls{0};
    int cancel_calls{0};

    void pushState(interfaces::HistoryRecoveryState next)
    {
        state = std::move(next);
        state_changed(state);
    }

    bool encryptWallet(const SecureString& p) override { return m_inner->encryptWallet(p); }
    bool isCrypted() override { return m_inner->isCrypted(); }
    bool lock() override { return m_inner->lock(); }
    util::Expected<void, wallet::WalletError> unlock(const SecureString& p) override { return m_inner->unlock(p); }
    bool isLocked() override { return m_inner->isLocked(); }
    util::Expected<void, wallet::WalletError> changeWalletPassphrase(const SecureString& o, const SecureString& n) override { return m_inner->changeWalletPassphrase(o, n); }
    void abortRescan() override { m_inner->abortRescan(); }
    bool backupWallet(const std::string& f) override { return m_inner->backupWallet(f); }
    std::string getWalletName() override { return m_inner->getWalletName(); }
    util::Result<CTxDestination> getNewDestination(const OutputType t, const std::string& l) override { return m_inner->getNewDestination(t, l); }
    bool getPubKey(const CScript& s, const CKeyID& a, CPubKey& k) override { return m_inner->getPubKey(s, a, k); }
    util::Expected<CExtPubKey, wallet::WalletError> addHDKey(const std::optional<CExtKey>& k) override { return m_inner->addHDKey(k); }
    SigningResult signMessage(const std::string& m, const PKHash& p, std::string& s) override { return m_inner->signMessage(m, p, s); }
    bool isSpendable(const CTxDestination& d) override { return m_inner->isSpendable(d); }
    bool setAddressBook(const CTxDestination& d, const std::string& n, const std::optional<wallet::AddressPurpose>& p) override { return m_inner->setAddressBook(d, n, p); }
    bool delAddressBook(const CTxDestination& d) override { return m_inner->delAddressBook(d); }
    bool getAddress(const CTxDestination& d, std::string* n, wallet::AddressPurpose* p) override { return m_inner->getAddress(d, n, p); }
    std::vector<interfaces::WalletAddress> getAddresses() override { return m_inner->getAddresses(); }
    std::vector<std::string> getAddressReceiveRequests() override { return m_inner->getAddressReceiveRequests(); }
    bool setAddressReceiveRequest(const CTxDestination& d, const std::string& i, const std::string& v) override { return m_inner->setAddressReceiveRequest(d, i, v); }
    util::Result<void> displayAddress(const CTxDestination& d) override { return m_inner->displayAddress(d); }
    bool lockCoin(const COutPoint& o, const bool w) override { return m_inner->lockCoin(o, w); }
    bool unlockCoin(const COutPoint& o) override { return m_inner->unlockCoin(o); }
    bool isLockedCoin(const COutPoint& o) override { return m_inner->isLockedCoin(o); }
    void listLockedCoins(std::vector<COutPoint>& o) override { m_inner->listLockedCoins(o); }
    util::Result<wallet::CreatedTransactionResult> createTransaction(const std::vector<wallet::CRecipient>& r, const wallet::CCoinControl& c, bool s, std::optional<unsigned int> cp) override { return m_inner->createTransaction(r, c, s, cp); }
    void commitTransaction(CTransactionRef tx, const std::vector<std::string>& m) override { m_inner->commitTransaction(std::move(tx), m); }
    bool transactionCanBeAbandoned(const Txid& t) override { return m_inner->transactionCanBeAbandoned(t); }
    bool abandonTransaction(const Txid& t) override { return m_inner->abandonTransaction(t); }
    bool transactionCanBeBumped(const Txid& t) override { return m_inner->transactionCanBeBumped(t); }
    bool createBumpTransaction(const Txid& t, const wallet::CCoinControl& c, std::vector<bilingual_str>& e, CAmount& o, CAmount& n, CMutableTransaction& m) override { return m_inner->createBumpTransaction(t, c, e, o, n, m); }
    bool signBumpTransaction(CMutableTransaction& m) override { return m_inner->signBumpTransaction(m); }
    bool commitBumpTransaction(const Txid& t, CMutableTransaction&& m, std::vector<bilingual_str>& e, Txid& b) override { return m_inner->commitBumpTransaction(t, std::move(m), e, b); }
    CTransactionRef getTx(const Txid& t) override { return m_inner->getTx(t); }
    interfaces::WalletTx getWalletTx(const Txid& t) override { return m_inner->getWalletTx(t); }
    std::set<interfaces::WalletTx> getWalletTxs() override { return m_inner->getWalletTxs(); }
    bool tryGetTxStatus(const Txid& t, interfaces::WalletTxStatus& s, int& n, int64_t& b) override { return m_inner->tryGetTxStatus(t, s, n, b); }
    interfaces::WalletTx getWalletTxDetails(const Txid& t, interfaces::WalletTxStatus& s, std::vector<std::string>& m, std::vector<std::string>& p, bool& im, int& nb) override { return m_inner->getWalletTxDetails(t, s, m, p, im, nb); }
    std::optional<common::PSBTError> fillPSBT(const common::PSBTFillOptions& o, size_t* n, PartiallySignedTransaction& p, bool& c) override { return m_inner->fillPSBT(o, n, p, c); }
    std::vector<wallet::ImportResult> importDescriptors(std::vector<wallet::ImportDescriptorRequest>& r) override { return m_inner->importDescriptors(r); }
    interfaces::WalletBalances getBalances() override { return m_inner->getBalances(); }
    bool tryGetBalances(interfaces::WalletBalances& b, uint256& h) override { return m_inner->tryGetBalances(b, h); }
    CAmount getBalance() override { return m_inner->getBalance(); }
    CAmount getAvailableBalance(const wallet::CCoinControl& c) override { return m_inner->getAvailableBalance(c); }
    bool txinIsMine(const CTxIn& i) override { return m_inner->txinIsMine(i); }
    bool txoutIsMine(const CTxOut& o) override { return m_inner->txoutIsMine(o); }
    CAmount getDebit(const CTxIn& i) override { return m_inner->getDebit(i); }
    CAmount getCredit(const CTxOut& o) override { return m_inner->getCredit(o); }
    CoinsList listCoins() override { return m_inner->listCoins(); }
    std::vector<interfaces::WalletTxOut> getCoins(const std::vector<COutPoint>& o) override { return m_inner->getCoins(o); }
    CAmount getRequiredFee(unsigned int b) override { return m_inner->getRequiredFee(b); }
    CAmount getMinimumFee(unsigned int b, const wallet::CCoinControl& c, std::optional<int>* t, FeeReason* r) override { return m_inner->getMinimumFee(b, c, t, r); }
    unsigned int getConfirmTarget() override { return m_inner->getConfirmTarget(); }
    bool hdEnabled() override { return m_inner->hdEnabled(); }
    bool canGetAddresses() override { return m_inner->canGetAddresses(); }
    bool privateKeysDisabled() override { return m_inner->privateKeysDisabled(); }
    bool taprootEnabled() override { return m_inner->taprootEnabled(); }
    bool hasExternalSigner() override { return m_inner->hasExternalSigner(); }
    OutputType getDefaultAddressType() override { return m_inner->getDefaultAddressType(); }
    CAmount getMaxTxFee() override { return m_inner->getMaxTxFee(); }
    void remove() override { m_inner->remove(); }
    std::unique_ptr<interfaces::Handler> handleUnload(UnloadFn fn) override { return m_inner->handleUnload(std::move(fn)); }
    std::unique_ptr<interfaces::Handler> handleShowProgress(ShowProgressFn fn) override { return m_inner->handleShowProgress(std::move(fn)); }
    std::unique_ptr<interfaces::Handler> handleStatusChanged(StatusChangedFn fn) override { return m_inner->handleStatusChanged(std::move(fn)); }
    std::unique_ptr<interfaces::Handler> handleAddressBookChanged(AddressBookChangedFn fn) override { return m_inner->handleAddressBookChanged(std::move(fn)); }
    std::unique_ptr<interfaces::Handler> handleTransactionChanged(TransactionChangedFn fn) override { return m_inner->handleTransactionChanged(std::move(fn)); }
    std::unique_ptr<interfaces::Handler> handleCanGetAddressesChanged(CanGetAddressesChangedFn fn) override { return m_inner->handleCanGetAddressesChanged(std::move(fn)); }
    wallet::CWallet* wallet() override { return m_inner->wallet(); }
    util::Result<std::string> exportWatchOnlyWallet(const fs::path& d) override { return m_inner->exportWatchOnlyWallet(d); }

    interfaces::HistoryRecoveryState getHistoryRecoveryState() override { return state; }
    std::unique_ptr<interfaces::Handler> handleHistoryRecoveryChanged(interfaces::HistoryRecoveryChangedFn fn) override
    {
        return interfaces::MakeSignalHandler(state_changed.connect(std::move(fn)));
    }
    void startHistoryRecovery() override
    {
        ++start_calls;
        if (on_start) on_start(*this);
    }
    void retryHistoryRecovery() override
    {
        ++retry_calls;
        if (on_retry) on_retry(*this);
    }
    void cancelHistoryRecovery() override
    {
        ++cancel_calls;
        if (on_cancel) on_cancel(*this);
    }

private:
    std::unique_ptr<interfaces::Wallet> m_inner;
};

struct ScopedWalletGUI {
    OptionsModel optionsModel;
    std::unique_ptr<ClientModel> clientModel;
    WalletContext* walletContext{nullptr};
    std::shared_ptr<CWallet> wallet;
    TestHistoryRecoveryWallet* testWallet{nullptr};
    std::unique_ptr<WalletModel> walletModel;

    ScopedWalletGUI(interfaces::Node& node, const std::shared_ptr<CWallet>& wallet_in, const PlatformStyle* platformStyle, bool wrap_recovery = false)
        : optionsModel(node), wallet(wallet_in)
    {
        bilingual_str error;
        QVERIFY(optionsModel.Init(error));
        clientModel = std::make_unique<ClientModel>(node, &optionsModel);
        walletContext = node.walletLoader().context();
        QVERIFY(AddWallet(*walletContext, wallet));
        std::unique_ptr<interfaces::Wallet> wallet_iface = interfaces::MakeWallet(*walletContext, wallet);
        if (wrap_recovery) {
            auto wrapped = std::make_unique<TestHistoryRecoveryWallet>(std::move(wallet_iface));
            testWallet = wrapped.get();
            wallet_iface = std::move(wrapped);
        }
        walletModel = std::make_unique<WalletModel>(std::move(wallet_iface), *clientModel, platformStyle);
    }

    ~ScopedWalletGUI()
    {
        walletModel.reset();
        if (walletContext && wallet) {
            RemoveWallet(*walletContext, wallet, /*load_on_start=*/std::nullopt);
        }
    }
};

void TestPrunedHistoryRecoveryGUI(interfaces::Node& node)
{
    TestChain100Setup test;
    for (int i = 0; i < 5; ++i) {
        test.CreateAndProcessBlock({}, GetScriptForRawPubKey(test.coinbaseKey.GetPubKey()));
    }
    auto wallet_loader = interfaces::MakeWalletLoader(*test.m_node.chain, *Assert(test.m_node.args));
    test.m_node.wallet_loader = wallet_loader.get();
    node.setContext(&test.m_node);

    std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));

    // 1) Non-pruned node (real wallet controller): ends in Disabled, banner hidden, Send enabled.
    {
        const std::shared_ptr<CWallet> wallet = SetupDescriptorsWallet(node, test);
        ScopedWalletGUI gui(node, wallet, platformStyle.get());
        WalletModel& walletModel = *gui.walletModel;
        WalletView walletView(&walletModel, platformStyle.get(), nullptr);
        walletView.setClientModel(gui.clientModel.get());

        auto* controller = walletModel.getHistoryRecoveryController();
        QVERIFY(controller != nullptr);
        auto* banner = walletView.findChild<PrunedHistoryRecoveryBanner*>("prunedHistoryRecoveryBanner");
        QVERIFY(banner != nullptr);

        controller->start();
        QTRY_COMPARE(walletModel.wallet().getHistoryRecoveryState().phase, interfaces::HistoryRecoveryPhase::Disabled);
        QTRY_VERIFY(!controller->active());
        QCOMPARE(controller->state(), PrunedHistoryRecoveryController::State::Disabled);
        QVERIFY(!walletModel.isHistoryIncomplete());
        QVERIFY(!banner->isVisibleTo(&walletView));

        auto* send_dialog = walletView.findChild<SendCoinsDialog*>();
        QVERIFY(send_dialog != nullptr);
        auto* send_button = send_dialog->findChild<QPushButton*>("sendButton");
        QVERIFY(send_button != nullptr);
        QVERIFY(send_button->isEnabled());

        walletModel.pollBalanceChanged();
        auto* overview_page = walletView.findChild<OverviewPage*>();
        QVERIFY(overview_page != nullptr);
        CompareBalance(walletModel, walletModel.wallet().getBalance(), overview_page->findChild<QLabel*>("labelBalance"));
    }

    // 2) Full recovery UI lifecycle through interfaces::Wallet: phases, balance/Send gating, Cancel, Retry, Error, Complete auto-hide.
    {
        const std::shared_ptr<CWallet> wallet = SetupDescriptorsWallet(node, test);
        ScopedWalletGUI gui(node, wallet, platformStyle.get(), /*wrap_recovery=*/true);
        WalletModel& walletModel = *gui.walletModel;
        walletModel.pollBalanceChanged();

        WalletView walletView(&walletModel, platformStyle.get(), nullptr);
        walletView.setClientModel(gui.clientModel.get());

        auto* controller = walletModel.getHistoryRecoveryController();
        controller->setCompletionHideIntervalForTesting(/*completion_hide_ms=*/40);
        auto* fake_wallet = gui.testWallet;

        auto* banner = walletView.findChild<PrunedHistoryRecoveryBanner*>("prunedHistoryRecoveryBanner");
        auto* status_label = banner->findChild<QLabel*>("recoveryStatusLabel");
        auto* error_label = banner->findChild<QLabel*>("recoveryErrorLabel");
        auto* progress_bar = banner->findChild<QProgressBar*>("recoveryProgressBar");
        auto* cancel_button = banner->findChild<QPushButton*>("recoveryCancelButton");
        auto* retry_button = banner->findChild<QPushButton*>("recoveryRetryButton");
        auto* unlock_button = banner->findChild<QPushButton*>("recoveryUnlockButton");
        auto* overview_page = walletView.findChild<OverviewPage*>();
        auto* overview_balance = overview_page->findChild<QLabel*>("labelBalance");
        auto* send_dialog = walletView.findChild<SendCoinsDialog*>();
        auto* send_button = send_dialog->findChild<QPushButton*>("sendButton");

        using Phase = interfaces::HistoryRecoveryPhase;
        int retry_attempt{0};
        fake_wallet->on_start = [](TestHistoryRecoveryWallet& w) {
            w.pushState({.phase = Phase::WaitingForNode, .started = true, .active = false, .incomplete = true});
        };
        fake_wallet->on_cancel = [](TestHistoryRecoveryWallet& w) {
            w.pushState({.phase = Phase::Cancelled, .started = true, .active = true, .incomplete = true});
        };
        fake_wallet->on_retry = [&](TestHistoryRecoveryWallet& w) {
            ++retry_attempt;
            if (retry_attempt == 1) {
                w.pushState({.phase = Phase::Failed, .error = "No peers available", .started = true, .active = false, .incomplete = true});
            } else {
                w.pushState({.phase = Phase::Rescanning, .current = 4, .total = 4, .rescanned_blocks = 4, .started = true, .active = true, .incomplete = true});
                w.pushState({.phase = Phase::Complete, .current = 1, .total = 1, .rescanned_blocks = 4, .started = true, .active = false, .incomplete = false});
            }
        };

        controller->start();

        // WaitingForNode: banner visible, indeterminate bar, balances masked, Send disabled.
        QTRY_COMPARE(controller->state(), PrunedHistoryRecoveryController::State::WaitingForNode);
        QCOMPARE(fake_wallet->start_calls, 1);
        QVERIFY(banner->isVisibleTo(&walletView));
        QVERIFY(progress_bar->isVisibleTo(banner));
        QCOMPARE(progress_bar->minimum(), 0);
        QCOMPARE(progress_bar->maximum(), 0);
        QVERIFY(walletModel.isHistoryIncomplete());
        QCOMPARE(overview_balance->text(), QStringLiteral("Recovering…"));
        QVERIFY(!send_button->isEnabled());
        QVERIFY(cancel_button->isVisibleTo(banner));
        QVERIFY(!retry_button->isVisibleTo(banner));
        QVERIFY(!unlock_button->isVisibleTo(banner));

        SendCoinsRecipient recipient;
        recipient.address = QString::fromStdString(EncodeDestination(PKHash()));
        recipient.amount = COIN;
        QVERIFY(!walletView.handlePaymentRequest(recipient));
        walletView.gotoSendCoinsPage();
        QCOMPARE(walletView.currentIndex(), 0);

        // Scanning: determinate progress bar at 50%.
        fake_wallet->pushState({.phase = Phase::Scanning, .current = 50, .total = 100, .scanned_blocks = 50, .total_blocks = 100, .started = true, .active = true, .incomplete = true});
        QTRY_COMPARE(controller->state(), PrunedHistoryRecoveryController::State::Scanning);
        QCOMPARE(progress_bar->maximum(), 1000);
        QCOMPARE(progress_bar->value(), 500);
        QVERIFY(status_label->text().contains(QStringLiteral("50")));
        QVERIFY(status_label->text().contains(QStringLiteral("100")));

        // Downloading -> Cancel calls cancelHistoryRecovery() -> Stopping -> Paused.
        fake_wallet->pushState({.phase = Phase::Downloading, .current = 2, .total = 4, .matched_blocks = 4, .downloaded_blocks = 2, .started = true, .active = true, .incomplete = true});
        QTRY_COMPARE(controller->state(), PrunedHistoryRecoveryController::State::Downloading);

        cancel_button->click();
        QCOMPARE(fake_wallet->cancel_calls, 1);
        QTRY_COMPARE(controller->state(), PrunedHistoryRecoveryController::State::Cancelled);
        QVERIFY(status_label->text().contains(QStringLiteral("Stopping")));
        QVERIFY(!retry_button->isVisibleTo(banner));

        // Worker unwinds to paused (active = false): Retry enabled, Send still disabled, Overview shows Incomplete.
        fake_wallet->pushState({.phase = Phase::Cancelled, .started = true, .active = false, .incomplete = true});
        QTRY_VERIFY(!controller->active());
        QVERIFY(status_label->text().contains(QStringLiteral("paused")));
        QCOMPARE(overview_balance->text(), QStringLiteral("Incomplete"));
        QVERIFY(walletModel.isHistoryIncomplete());
        QVERIFY(!send_button->isEnabled());
        QVERIFY(retry_button->isVisibleTo(banner));
        QVERIFY(retry_button->isEnabled());

        // Retry 1 -> Failed -> error displayed, Retry remains available.
        retry_button->click();
        QCOMPARE(fake_wallet->retry_calls, 1);
        QTRY_COMPARE(controller->state(), PrunedHistoryRecoveryController::State::Error);
        QVERIFY(error_label->isVisibleTo(banner));
        QCOMPARE(error_label->text(), QStringLiteral("No peers available"));
        QVERIFY(walletModel.isHistoryIncomplete());
        QVERIFY(!send_button->isEnabled());
        QVERIFY(retry_button->isVisibleTo(banner));

        // Retry 2 -> Complete -> Send re-enabled, balance restored, banner auto-hides.
        retry_button->click();
        QCOMPARE(fake_wallet->retry_calls, 2);
        QTRY_COMPARE(controller->state(), PrunedHistoryRecoveryController::State::Complete);
        QVERIFY(!walletModel.isHistoryIncomplete());
        QVERIFY(send_button->isEnabled());
        CompareBalance(walletModel, walletModel.wallet().getBalance(), overview_balance);
        QVERIFY(banner->isVisibleTo(&walletView));
        QCOMPARE(status_label->text(), QStringLiteral("Wallet history recovered"));

        // Auto-hide after completion timer (~40ms).
        QTRY_VERIFY(!banner->isVisibleTo(&walletView));
    }

    // 3) Locked encrypted wallet: Unlock button triggers requireUnlock, retries unlocked, and relocks before Complete.
    {
        const std::shared_ptr<CWallet> wallet = SetupDescriptorsWallet(node, test);
        const SecureString passphrase{"test-passphrase"};
        QVERIFY(wallet->EncryptWallet(passphrase));
        QVERIFY(wallet->IsLocked());

        ScopedWalletGUI gui(node, wallet, platformStyle.get(), /*wrap_recovery=*/true);
        WalletModel& walletModel = *gui.walletModel;
        WalletView walletView(&walletModel, platformStyle.get(), nullptr);
        walletView.setClientModel(gui.clientModel.get());

        // Replace synchronous AskPassphraseDialog modal with deterministic unlock handler.
        QObject::disconnect(&walletModel, &WalletModel::requireUnlock, &walletView, &WalletView::unlockWallet);
        int unlock_prompts{0};
        QObject::connect(&walletModel, &WalletModel::requireUnlock, &walletView, [&] {
            ++unlock_prompts;
            QVERIFY(walletModel.wallet().unlock(passphrase).has_value());
        });

        auto* controller = walletModel.getHistoryRecoveryController();
        auto* fake_wallet = gui.testWallet;
        auto* banner = walletView.findChild<PrunedHistoryRecoveryBanner*>("prunedHistoryRecoveryBanner");
        auto* unlock_button = banner->findChild<QPushButton*>("recoveryUnlockButton");
        auto* retry_button = banner->findChild<QPushButton*>("recoveryRetryButton");
        auto* cancel_button = banner->findChild<QPushButton*>("recoveryCancelButton");

        using Phase = interfaces::HistoryRecoveryPhase;
        bool saw_unlocked{false};
        fake_wallet->on_start = [](TestHistoryRecoveryWallet& w) {
            w.pushState({.phase = Phase::WaitingForWallet, .started = true, .active = false, .incomplete = true, .needs_unlock = true});
        };
        fake_wallet->on_retry = [&](TestHistoryRecoveryWallet& w) {
            if (!wallet->IsLocked()) {
                saw_unlocked = true;
                w.pushState({.phase = Phase::Scanning, .current = 1, .total = 1, .scanned_blocks = 1, .total_blocks = 1, .started = true, .active = true, .incomplete = true});
                w.pushState({.phase = Phase::Complete, .current = 1, .total = 1, .scanned_blocks = 1, .total_blocks = 1, .started = true, .active = false, .incomplete = false});
            }
        };

        controller->start();
        QTRY_COMPARE(controller->state(), PrunedHistoryRecoveryController::State::WaitingForWallet);
        QVERIFY(controller->needsUnlock());
        QVERIFY(unlock_button->isVisibleTo(banner));
        QVERIFY(unlock_button->isEnabled());
        QVERIFY(cancel_button->isVisibleTo(banner));
        QVERIFY(!retry_button->isVisibleTo(banner));

        unlock_button->click();
        QTRY_COMPARE(controller->state(), PrunedHistoryRecoveryController::State::Complete);
        QCOMPARE(unlock_prompts, 1);
        QVERIFY(saw_unlocked);
        QVERIFY(!walletModel.isHistoryIncomplete());
        // Wallet must be automatically relocked before Complete is observed.
        QVERIFY(wallet->IsLocked());
    }

    // 4) Teardown while recovery is actively Scanning calls cancelHistoryRecovery() and disconnects cleanly.
    {
        const std::shared_ptr<CWallet> wallet = SetupDescriptorsWallet(node, test);
        int cancel_calls{0};
        {
            ScopedWalletGUI gui(node, wallet, platformStyle.get(), /*wrap_recovery=*/true);
            WalletModel& walletModel = *gui.walletModel;
            WalletView walletView(&walletModel, platformStyle.get(), nullptr);
            walletView.setClientModel(gui.clientModel.get());

            auto* controller = walletModel.getHistoryRecoveryController();
            auto* fake_wallet = gui.testWallet;
            using Phase = interfaces::HistoryRecoveryPhase;
            fake_wallet->on_start = [](TestHistoryRecoveryWallet& w) {
                w.pushState({.phase = Phase::Scanning, .current = 1, .total = 10, .started = true, .active = true, .incomplete = true});
            };
            fake_wallet->on_cancel = [&](TestHistoryRecoveryWallet&) {
                ++cancel_calls;
            };

            controller->start();
            QTRY_COMPARE(controller->state(), PrunedHistoryRecoveryController::State::Scanning);
        }
        QVERIFY(cancel_calls >= 1);
    }
}

} // namespace

void WalletTests::walletTests()
{
    TestGUI(m_node);
}

void WalletTests::prunedHistoryRecoveryTests()
{
    TestPrunedHistoryRecoveryGUI(m_node);
}
