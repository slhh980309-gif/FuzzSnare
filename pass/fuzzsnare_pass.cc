// FuzzSnare compile-time pass (LLVM 12, legacy pass manager).
//
// Per translation unit:
//   1. Candidate basic blocks B = blocks whose terminator has >= 2 successors
//      ("valid branch candidate basic blocks" in the paper).
//   2. D_i = shortest-path depth from the function entry; I_i = number of predecessors.
//      Score_raw = (D_i / max(D)) * (I_i / max(I));  Score = Score_raw / max(Score_raw).
//   3. C = top-K of B by Score, inside the translation unit.
//   4. Every block in B increments its counter (++__fb_cnt[i]); every block in C
//      additionally calls __fb_key(i). The runtime library decides by gate state
//      whether that call does anything (coverage pollution / delay / fake crash).
//   5. A global constructor registers the arrays: __fb_init(cnt, score, n, ablation).
//
// Ablations (-mllvm -fb-ablation=N):
//   1 w/o Score   : deterministic pseudo-random key selection, uniform scores
//   2 w/o Gate    : runtime never gates (stats = 1 from the first record)
//   3 w/o Stage   : runtime enables all three modules as soon as stats = 1
//   4 w/o TriCrab : runtime keeps the gate but never runs any interference module

#include "llvm/ADT/DenseMap.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/Pass.h"
#include "llvm/IR/LegacyPassManager.h"
#include "llvm/Transforms/IPO/PassManagerBuilder.h"
#include "llvm/Transforms/Utils/ModuleUtils.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Config/llvm-config.h"

#include <algorithm>
#include <deque>
#include <random>
#include <vector>

using namespace llvm;

static cl::opt<double> FBKRatio("fb-k", cl::init(0.10),
                                cl::desc("FuzzSnare: top-K ratio of candidate blocks"));
static cl::opt<int> FBAblation("fb-ablation", cl::init(0),
                               cl::desc("FuzzSnare: 0 full, 1 w/o Score, 2 w/o Gate, "
                                        "3 w/o Stage, 4 w/o TriCrab"));
static cl::opt<double> FBW1("fb-w1", cl::init(0.5), cl::desc("FuzzSnare: depth weight"));
static cl::opt<double> FBW2("fb-w2", cl::init(0.5), cl::desc("FuzzSnare: in-degree weight"));

namespace {

static bool skipFunction(const Function& F) {
  if (F.isDeclaration() || F.empty() || F.hasFnAttribute("skipinstrument"))
    return true;
  StringRef name = F.getName();
  return name.startswith("__fb_") || name.startswith("__afl") || name.startswith("__sanitizer_") ||
         name.startswith("__asan") || name.startswith("__msan") || name.startswith("__ubsan") ||
         name.startswith("LLVMFuzzer") || name.startswith("llvm.") ||
         name.startswith("_GLOBAL__sub_I_");
}

struct FBPass : public ModulePass {
  static char ID;
  FBPass() : ModulePass(ID) {}

  bool runOnModule(Module& M) override {
    /* FB_ABLATION=<n> in the build environment selects the ablation (libtool rewrites
     * -mllvm options on the final link, so an environment variable is more robust). */
    const char* ab = getenv("FS_ABLATION"); if (!ab) ab = getenv("FB_ABLATION"); if (ab)
      if (*ab >= '0' && *ab <= '4') FBAblation.setValue(atoi(ab));
    if (getenv("FB_DEBUG")) errs() << "FuzzSnare: enter " << M.getName() << "\n";
    LLVMContext& C = M.getContext();
    Type* I32 = Type::getInt32Ty(C);
    Type* F32 = Type::getFloatTy(C);

    std::vector<BasicBlock*> candidates;
    std::vector<float> scores;

    for (Function& F : M) {
      if (skipFunction(F)) continue;

      DenseMap<BasicBlock*, unsigned> depth;
      std::deque<BasicBlock*> queue;
      BasicBlock* entry = &F.getEntryBlock();
      depth[entry] = 0;
      queue.push_back(entry);
      while (!queue.empty()) {
        BasicBlock* bb = queue.front();
        queue.pop_front();
        for (BasicBlock* succ : successors(bb)) {
          if (!depth.count(succ)) {
            depth[succ] = depth[bb] + 1;
            queue.push_back(succ);
          }
        }
      }

      std::vector<BasicBlock*> blocks;
      unsigned maxDepth = 0, maxIn = 0;
      for (BasicBlock& bb : F) {
        Instruction* term = bb.getTerminator();
        if (!term || term->getNumSuccessors() < 2) continue;
        unsigned in = unsigned(std::distance(pred_begin(&bb), pred_end(&bb)));
        blocks.push_back(&bb);
        maxDepth = std::max(maxDepth, depth.lookup(&bb));
        maxIn = std::max(maxIn, in);
      }
      if (blocks.empty()) continue;

      for (BasicBlock* bb : blocks) {
        double d = maxDepth ? double(depth.lookup(bb)) / maxDepth : 0.0;
        unsigned in = unsigned(std::distance(pred_begin(bb), pred_end(bb)));
        double i = maxIn ? double(in) / maxIn : 0.0;
        candidates.push_back(bb);
        scores.push_back(float(d * i)); /* Scheme A: normalized product D* * I* matching Eq.(4) */
      }
    }
    if (candidates.empty()) return false;

    float maxRaw = *std::max_element(scores.begin(), scores.end());
    if (maxRaw <= 0.f) maxRaw = 1.f;
    for (float& s : scores) s = s / maxRaw;

    const unsigned n = unsigned(candidates.size());
    const unsigned k = std::max(1u, unsigned(std::ceil(FBKRatio.getValue() * n)));
    std::vector<unsigned> order(n);
    for (unsigned i = 0; i < n; ++i) order[i] = i;
    if (FBAblation.getValue() == 1) {
      size_t seed = std::hash<std::string>()(M.getName().str());
      std::mt19937 rng(unsigned(seed) ^ 20261214u);
      std::shuffle(order.begin(), order.end(), rng);
      std::fill(scores.begin(), scores.end(), 1.0f);
    } else {
      std::stable_sort(order.begin(), order.end(),
                       [&](unsigned a, unsigned b) { return scores[a] > scores[b]; });
    }
    std::vector<bool> isKey(n, false);
    for (unsigned i = 0; i < k && i < n; ++i) isKey[order[i]] = true;

    // Module-private arrays (several translation units may be linked together).
    ArrayType* cntTy = ArrayType::get(I32, n);
    auto* cnt = new GlobalVariable(M, cntTy, false, GlobalValue::PrivateLinkage,
                                   ConstantAggregateZero::get(cntTy), "__fb_cnt");
    cnt->setAlignment(Align(4));
    ArrayType* scoreTy = ArrayType::get(F32, n);
    std::vector<Constant*> scoreInit;
    for (float s : scores) scoreInit.push_back(ConstantFP::get(F32, s));
    auto* score = new GlobalVariable(M, scoreTy, false, GlobalValue::PrivateLinkage,
                                     ConstantArray::get(scoreTy, scoreInit), "__fb_score");
    score->setAlignment(Align(4));

    FunctionCallee initFn = M.getOrInsertFunction(
        "__fb_init",
        FunctionType::get(Type::getVoidTy(C),
                          {cntTy->getPointerTo(0), scoreTy->getPointerTo(0), I32, I32}, false));
    FunctionCallee keyFn = M.getOrInsertFunction(
        "__fb_key", FunctionType::get(Type::getVoidTy(C), {I32}, false));
    cast<Function>(initFn.getCallee())->addFnAttr(Attribute::NoUnwind);
    cast<Function>(keyFn.getCallee())->addFnAttr(Attribute::NoUnwind);

    for (unsigned i = 0; i < n; ++i) {
      IRBuilder<> b(&*candidates[i]->getFirstInsertionPt());
      Value* slot = b.CreateConstInBoundsGEP2_32(cntTy, cnt, 0, i);
      Value* old = b.CreateLoad(I32, slot);
      b.CreateStore(b.CreateAdd(old, ConstantInt::get(I32, 1)), slot);
      if (isKey[i]) b.CreateCall(keyFn, {ConstantInt::get(I32, i)});
    }

    // Registration constructor, unique per translation unit.
    std::string ctorName = "__fb_ctor." + M.getName().str();
    for (char& ch : ctorName)
      if (!(isalnum(unsigned(ch)) || ch == '_' || ch == '.')) ch = '_';
    auto* ctor = Function::Create(FunctionType::get(Type::getVoidTy(C), false),
                                  GlobalValue::InternalLinkage, ctorName, &M);
    IRBuilder<> b(BasicBlock::Create(C, "entry", ctor));
    b.CreateCall(initFn, {cnt, score, ConstantInt::get(I32, n),
                          ConstantInt::get(I32, FBAblation.getValue())});
    b.CreateRetVoid();
    appendToGlobalCtors(M, ctor, 65535 /* after the AFL runtime constructor (65535 too, declared first) */);

    errs() << "FuzzSnare: " << M.getName() << " candidates=" << n << " keys=" << k
           << " ablation=" << FBAblation.getValue() << "\n";
    return true;
  }
};

}  // namespace

char FBPass::ID = 0;
static RegisterPass<FBPass> X("fb-pass", "FuzzSnare candidate scoring and instrumentation");

static void registerFB(const PassManagerBuilder&, legacy::PassManagerBase& PM) {
  PM.add(new FBPass());
}
/* afl-clang-fast of SLIME compiles with full LTO; the LTO link pipeline invokes
 * the extension point EP_FullLinkTimeOptimizationLast (same hook as the AFL
 * coverage pass), where EP_OptimizerLast is not reached. */
static RegisterStandardPasses RegisterFB(PassManagerBuilder::EP_FullLinkTimeOptimizationLast,
                                         registerFB);
