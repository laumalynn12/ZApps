    use super::demangle_symbol;

    #[test]
    fn demangles_nested_methods_and_builtins() {
        assert_eq!(
            demangle_symbol("_ZN6Player10TakeDamageEif"),
            "Player::TakeDamage(int, float)"
        );
        assert_eq!(
            demangle_symbol("_ZN4Game6Engine4InitEv"),
            "Game::Engine::Init()"
        );
        assert_eq!(
            demangle_symbol("_ZNK6Wallet7GetGoldEv"),
            "Wallet::GetGold() const"
        );
        assert_eq!(demangle_symbol("JNI_OnLoad"), "JNI_OnLoad");
    }

    #[test]
    fn guards_substitution_bomb_and_leftover_input() {
        // Exponential substitution bomb must cap output and safely fall back to raw name.
        let mut bomb = "_ZN1A1FE".to_string();
        for i in 0..24 {
            bomb = format!(
                "_Z3fooP{}{}",
                if i == 0 {
                    "4Base".to_string()
                } else {
                    format!("S{}_", i - 1)
                },
                ""
            );
        }
        // Real doubling bomb: f(Pair<T,T>,...)
        let real_bomb = format!("_Z1f4Seed{}", "S_S_".repeat(12));
        let out = demangle_symbol(&real_bomb);
        assert!(out.len() <= 4096);
        let _ = bomb;

        // Unconsumed garbage at end must return raw symbol.
        let bad = "_ZN3Foo3BarEvEXTRA_GARBAGE";
        assert_eq!(demangle_symbol(bad), bad);

        // Operator + template test.
        assert_eq!(
            demangle_symbol("_ZN3VecIiEixEi"),
            "Vec<int>::operator[](int)"
        );
    }

    /// Substitution table must not drift.
    #[test]
    fn substitution_table_does_not_drift() {
        assert_eq!(demangle_symbol("_ZN1N1fE1AS0_"), "N::f(A, A)");
        assert_eq!(
            demangle_symbol("_ZN1N1fERK1AS1_"),
            "N::f(A const&, A const)"
        );
        assert_eq!(
            demangle_symbol("_ZN5physx11PxMeshQuery23findOverlapTriangleMeshERKNS_10PxGeometryERKNS_11PxTransformERKNS_22PxTriangleMeshGeometryES6_PjjjRb"),
            "physx::PxMeshQuery::findOverlapTriangleMesh(physx::PxGeometry const&, physx::PxTransform const&, physx::PxTriangleMeshGeometry const&, physx::PxTransform const&, unsigned int*, unsigned int, unsigned int, bool&)"
        );
        assert_eq!(
            demangle_symbol("_ZN6icu_538Collator14getDisplayNameERKNS_6LocaleES3_RNS_13UnicodeStringE"),
            "icu_53::Collator::getDisplayName(icu_53::Locale const&, icu_53::Locale const&, icu_53::UnicodeString&)"
        );
    }

    /// Template parameters, char16_t, expressions, lambdas, arrays,
    /// variadic, extern-"C", address literals, conversion operators, wchar_t,
    /// decltype / nullptr_t — all with real libUE4.so `.dynsym` names
    /// (expected outputs verified with `c++filt`), except `FY` for which
    /// libUE4.so has no genuine function-type occurrence.
    #[test]
    fn c2_template_params_and_char16() {
        assert_eq!(
            demangle_symbol("_Z32GenerateReferencedUniformBuffersPKDsS0_"),
            "GenerateReferencedUniformBuffers(char16_t const*, char16_t const*)"
        );
        assert_eq!(
            demangle_symbol("_ZneI6AActor14FWeakObjectPtrEbRK14TWeakObjectPtrIT_T0_EDn"),
            "bool operator!=<AActor, FWeakObjectPtr>(TWeakObjectPtr<AActor, FWeakObjectPtr> const&, std::nullptr_t)"
        );
    }

    #[test]
    fn c2_template_arg_expressions() {
        assert_eq!(
            demangle_symbol("_Z31AddStructReferencedObjectsOrNotI24FRuntimeCurveLinearColorEN9TEnableIfIXntsr20TStructOpsTypeTraitsIT_EE30WithAddStructReferencedObjectsEvE4TypeEPKvR19FReferenceCollector"),
            "TEnableIf<!TStructOpsTypeTraits<FRuntimeCurveLinearColor>::WithAddStructReferencedObjects, void>::Type AddStructReferencedObjectsOrNot<FRuntimeCurveLinearColor>(void const*, FReferenceCollector&)"
        );
    }

    #[test]
    fn c2_lambda() {
        assert_eq!(
            demangle_symbol("_ZTSZN3gpg28InternalizeBlockingRefHelperIbEENS_16InternalCallbackIJRKT_EEENS_14BlockingHelperIS2_EEEUlRKbE_"),
            "typeinfo name for gpg::InternalCallback<bool const&> gpg::InternalizeBlockingRefHelper<bool>(gpg::BlockingHelper<bool>)::'lambda'(bool const&)"
        );
    }

    #[test]
    fn c2_array_variadic_and_address_literal() {
        assert_eq!(
            demangle_symbol("_ZN7FString4JoinIA2_PKDsEES_RKT_S2_"),
            "FString FString::Join<char16_t const* [2]>(char16_t const* const (&) [2], char16_t const*)"
        );
        assert_eq!(
            demangle_symbol("_ZN4FMsg27SendNotificationStringfImplEPKDsz"),
            "FMsg::SendNotificationStringfImpl(char16_t const*, ...)"
        );
        assert_eq!(
            demangle_symbol("_ZN5physx2Cm12DelegateTaskINS_2Pt9CollisionEXadL_ZNS3_12mergeResultsEPNS_10PxBaseTaskEEEED2Ev"),
            "physx::Cm::DelegateTask<physx::Pt::Collision, &physx::Pt::Collision::mergeResults(physx::PxBaseTask*)>::~DelegateTask()"
        );
    }

    #[test]
    fn c2_conversion_operator_and_extern_c_fn_type() {
        assert_eq!(
            demangle_symbol("_ZNKSt13__atomic_baseIiEcviEv"),
            "std::__atomic_base<int>::operator int() const"
        );
        // No genuine `FY` function type in libUE4.so; synthetic, `c++filt`-checked.
        assert_eq!(demangle_symbol("_Z1fPFYivE"), "f(int (*)())");
        assert_eq!(demangle_symbol("_Z1fFYivE"), "f(int ())");
    }
    #[test]
    fn c2_std_prefix_spacing_and_volatile() {
        // `St` is a prefix: a following source name / operator joins it.
        assert_eq!(
            demangle_symbol("_Z1fSt6vectorIiE1AS0_"),
            "f(std::vector<int>, A, std::vector<int>)"
        );
        assert_eq!(demangle_symbol("_Z1fStpl"), "f(std::operator+)");
        assert_eq!(demangle_symbol("_Z1f1AS_pl"), "f(A, A, operator+)");
        // The compound template name is a candidate (`S_` is `std::vector`).
        assert_eq!(
            demangle_symbol("_Z1fSt6vectorIiES_S0_"),
            "f(std::vector<int>, std::vector, std::vector<int>)"
        );
        // A numbered-substitution template name is NOT re-pushed.
        assert_eq!(demangle_symbol("_Z1f1AS_IiES0_"), "f(A, A<int>, A<int>)");
        // `Ss` / `So` expand to the full libiberty types (real libUE4.so names).
        assert_eq!(
            demangle_symbol("_ZN3gpg18AchievementManager9IncrementERKSs"),
            "gpg::AchievementManager::Increment(std::string const&)"
        );
        assert_eq!(
            demangle_symbol("_ZN3gpglsERSoNSt6chrono8durationIlSt5ratioILl1ELl1000EEEE"),
            "gpg::operator<<(std::ostream&, std::chrono::duration<long, std::ratio<1l, 1000l> >)"
        );
        // `> >` spacing: a space before the closing `>` when the last
        // argument ends with `>` — except after an empty `J` pack.
        assert_eq!(demangle_symbol("_Z1f1AI1BIiEE"), "f(A<B<int> >)");
        assert_eq!(demangle_symbol("_Z1f1AI1BIiEJEE"), "f(A<B<int>>)");
        assert_eq!(
            demangle_symbol("_Z1f1AI1BIiEJ1CIiEEE"),
            "f(A<B<int>, C<int> >)"
        );
        // `volatile` / `restrict` types ARE substitution candidates.
        assert_eq!(demangle_symbol("_Z1fViS_"), "f(int volatile, int volatile)");
        assert_eq!(demangle_symbol("_Z1friS_"), "f(int restrict, int restrict)");
        // Real `std::` nested-name case from libUE4.so.
        assert_eq!(
            demangle_symbol("_ZNSt8_Rb_treeIPvSt4pairIKS0_St4listIN3gpg5EntryESaIS5_EEESt10_Select1stIS8_ESt4lessIS0_ESaIS8_EE24_M_get_insert_unique_posERS2_"),
            "std::_Rb_tree<void*, std::pair<void* const, std::list<gpg::Entry, std::allocator<gpg::Entry> > >, std::_Select1st<std::pair<void* const, std::list<gpg::Entry, std::allocator<gpg::Entry> > > >, std::less<void*>, std::allocator<std::pair<void* const, std::list<gpg::Entry, std::allocator<gpg::Entry> > > > >::_M_get_insert_unique_pos(void* const&)"
        );
        assert_eq!(
            demangle_symbol("_ZNSt17_Function_handlerIFvvEZN3gpg31RealTimeEventListenerHelperImpl28WrappedRealTimeEventListener17OnP2PDisconnectedERKNS1_12RealTimeRoomERKNS1_22MultiplayerParticipantEEUlvE_E9_M_invokeERKSt9_Any_data"),
            "std::_Function_handler<void (), gpg::RealTimeEventListenerHelperImpl::WrappedRealTimeEventListener::OnP2PDisconnected(gpg::RealTimeRoom const&, gpg::MultiplayerParticipant const&)::'lambda'()>::_M_invoke(std::_Any_data const&)"
        );
    }

    #[test]
    fn c2_address_literal_wchar_decltype_and_template_param() {
        // `ad` + `L_Z`: nested name -> `&name` (params dropped); plain name
        // with params -> `&(name(params))`; no params -> `&name`.
        assert_eq!(
            demangle_symbol("_Z1fIXadL_Z1gPiEEEvv"),
            "void f<&g(int*)>()"
        );
        assert_eq!(
            demangle_symbol("_Z1fIXadL_ZN1A1gEPiEEEvv"),
            "void f<&A::g(int*)>()"
        );
        assert_eq!(demangle_symbol("_Z1fIXadL_Z1gEEEvv"), "void f<&g>()");
        // Bare `L_Z` keeps the parameters, for plain and nested names.
        assert_eq!(demangle_symbol("_Z1fIL_Z1gPiEEvv"), "void f<g(int*)>()");
        assert_eq!(demangle_symbol("_Z1fIL_Z1gEEvv"), "void f<g()>()");
        // Real `L_Z` cases from libUE4.so.
        assert_eq!(
            demangle_symbol("_ZN5physx2Cm12DelegateTaskINS_2Pt9CollisionEXadL_ZNS3_12mergeResultsEPNS_10PxBaseTaskEEEED2Ev"),
            "physx::Cm::DelegateTask<physx::Pt::Collision, &physx::Pt::Collision::mergeResults(physx::PxBaseTask*)>::~DelegateTask()"
        );
        assert_eq!(
            demangle_symbol("_ZN19UE4Function_Private28IFunction_OwnedObject_OnHeapIZN13TOpenGLBufferI22FOpenGLBaseIndexBufferLj34963EXadL_Z28CachedBindElementArrayBufferjEEED1EvEUlvE_E7DestroyEv"),
            "UE4Function_Private::IFunction_OwnedObject_OnHeap<TOpenGLBuffer<FOpenGLBaseIndexBuffer, 34963u, &CachedBindElementArrayBuffer(unsigned int)>::~TOpenGLBuffer()::'lambda'()>::Destroy()"
        );
        // `const` on a function-pointer declarator goes inside the parens
        // (`(* const&)`), real libUE4.so name.
        assert_eq!(
            demangle_symbol("_ZN4TSetI6TTupleIJ5FNamePFP13UScriptStructvEEE27TDefaultMapHashableKeyFuncsIS1_S5_Lb0EE20FDefaultSetAllocatorE7EmplaceI16TPairInitializerIOS1_RKS5_EEE13FSetElementIdOT_Pb"),
            "FSetElementId TSet<TTuple<FName, UScriptStruct* (*)()>, TDefaultMapHashableKeyFuncs<FName, UScriptStruct* (*)(), false>, FDefaultSetAllocator>::Emplace<TPairInitializer<FName&&, UScriptStruct* (* const&)()> >(TPairInitializer<FName&&, UScriptStruct* (* const&)()>&&, bool*)"
        );
        // `const` on a lambda's `operator()` (real libUE4.so name).
        assert_eq!(
            demangle_symbol("_ZZN5Chaos24TBoundingVolumeHierarchyINS_18TPBDRigidParticlesIfLi3EEEfLi3EE17GenerateNextLevelERKNS_7TVectorIfLi3EEES7_RK6TArrayIi17FDefaultAllocatorEiibENKUliE_clEi"),
            "Chaos::TBoundingVolumeHierarchy<Chaos::TPBDRigidParticles<float, 3>, float, 3>::GenerateNextLevel(Chaos::TVector<float, 3> const&, Chaos::TVector<float, 3> const&, TArray<int, FDefaultAllocator> const&, int, int, bool)::'lambda'(int)::operator()(int) const"
        );
        // `wchar_t` as a template argument (real libUE4.so name).
        assert_eq!(
            demangle_symbol("_ZN22FGenericPlatformString19GetEncodingTypeNameIwEEPKDsv"),
            "char16_t const* FGenericPlatformString::GetEncodingTypeName<wchar_t>()"
        );
        // `DT` / `Dt` have no genuine occurrence in libUE4.so (only `Dn`);
        // synthetic, `c++filt`-checked.
        assert_eq!(demangle_symbol("_Z1fDT1aEv"), "f(decltype (a), void)");
        assert_eq!(demangle_symbol("_Z1fDt1aEv"), "f(decltype (a), void)");
        // Short `T_` template-parameter example (real libUE4.so name).
        assert_eq!(
            demangle_symbol("_ZN42FDistanceFieldCulledObjectBufferParameters3SetIP17FRHIComputeShader24FRHICommandListImmediateEEvRT0_RKT_RK33FDistanceFieldCulledObjectBuffers"),
            "void FDistanceFieldCulledObjectBufferParameters::Set<FRHIComputeShader*, FRHICommandListImmediate>(FRHICommandListImmediate&, FRHIComputeShader* const&, FDistanceFieldCulledObjectBuffers const&)"
        );
    }
    #[test]
    fn c2_lambda_discriminator_template_param_push_and_fn_ptr_return() {
        // Lambda discriminator: absent / bare `_` -> no number; `N_` -> `N`.
        assert_eq!(
            demangle_symbol("_ZZ1fvENKUliE_clEi"),
            "f()::'lambda'(int)::operator()(int) const"
        );
        assert_eq!(
            demangle_symbol("_ZZ1fvENKUliE1_clEi"),
            "f()::'lambda1'(int)::operator()(int) const"
        );
        assert_eq!(
            demangle_symbol("_ZZ1fvENKUliE3_clEi"),
            "f()::'lambda3'(int)::operator()(int) const"
        );
        // `_` followed by digits after a lambda is rejected.
        assert_eq!(
            demangle_symbol("_ZZ1fvENKUliE_2_clEi"),
            "_ZZ1fvENKUliE_2_clEi"
        );
        // A direct `T_` pushes a substitution, an `XT_` (expression) does not.
        assert_eq!(
            demangle_symbol("_ZN1N1fI1A1BLi3EEE1CIT0_XT1_EES4_i"),
            "C<B, 3> N::f<A, B, 3>(B, int)"
        );
        assert_eq!(
            demangle_symbol("_ZN1N1fI1A1BLi3EEE1CIT0_XT1_EES5_i"),
            "C<B, 3> N::f<A, B, 3>(C<B, 3>, int)"
        );
        // A function type returning a function pointer merges declarators.
        assert_eq!(demangle_symbol("_Z1fFPFivEPiE"), "f(int (*(int*))())");
        assert_eq!(demangle_symbol("_Z1fFPFviEPiE"), "f(void (*(int*))(int))");
        assert_eq!(demangle_symbol("_Z1fFPFivEvE"), "f(int (*())())");
        assert_eq!(demangle_symbol("_Z1fPFivE"), "f(int (*)())");
        // `typeinfo name for` a pointer to a function type (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZTSPFvSt8functionIFvvEEE"),
            "typeinfo name for void (*)(std::function<void ()>)"
        );
        // Pointer-to-member-function types print a space after the return.
        assert_eq!(
            demangle_symbol("_ZN5physx2Sn8MetaData11addNewClassEPKciPNS0_9MetaClassEMNS0_5ConvXEFvS3_RKNS0_15PxMetaDataEntryES9_E"),
            "physx::Sn::MetaData::addNewClass(char const*, int, physx::Sn::MetaClass*, void (physx::Sn::ConvX::*)(char const*, physx::Sn::PxMetaDataEntry const&, physx::Sn::PxMetaDataEntry const&))"
        );
        // Reference collapsing: `&&` + `&` = `&` (real libUE4.so names).
        assert_eq!(
            demangle_symbol("_ZN4TSetIN22FLinkerPlaceholderBase29FPlaceholderValuePropertyPathE15DefaultKeyFuncsIS1_Lb0EE20FDefaultSetAllocatorE7EmplaceIRKS1_EE13FSetElementIdOT_Pb"),
            "FSetElementId TSet<FLinkerPlaceholderBase::FPlaceholderValuePropertyPath, DefaultKeyFuncs<FLinkerPlaceholderBase::FPlaceholderValuePropertyPath, false>, FDefaultSetAllocator>::Emplace<FLinkerPlaceholderBase::FPlaceholderValuePropertyPath const&>(FLinkerPlaceholderBase::FPlaceholderValuePropertyPath const&, bool*)"
        );
        assert_eq!(
            demangle_symbol("_ZN10TSortedMapI5FNameS0_17FDefaultAllocator5TLessIS0_EE7EmplaceIRKS0_S7_EERS0_OT_OT0_"),
            "FName& TSortedMap<FName, FName, FDefaultAllocator, TLess<FName> >::Emplace<FName const&, FName const&>(FName const&, FName const&)"
        );
        // Real `T_` / `XT_` substitution-count case from libUE4.so.
        assert_eq!(
            demangle_symbol("_ZN5Chaos28ComputeGlobalBoxAndSplitAxisI6TArrayIPNS_7TSphereIfLi3EEE17FDefaultAllocatorEfLi3EEEKNS_4TBoxIT0_XT1_EEERKT_RKS1_IiS5_ERKS1_IS9_S5_EbRi"),
            "Chaos::TBox<float, 3> const Chaos::ComputeGlobalBoxAndSplitAxis<TArray<Chaos::TSphere<float, 3>*, FDefaultAllocator>, float, 3>(TArray<Chaos::TSphere<float, 3>*, FDefaultAllocator> const&, TArray<int, FDefaultAllocator> const&, TArray<Chaos::TBox<float, 3>, FDefaultAllocator> const&, bool, int&)"
        );
    }
    #[test]
    fn c2_last_name_destructor_operator_spacing_and_multidim_array() {
        // A destructor/constructor takes its name from the most recently
        // parsed name, not the prefix's last component (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZN10TGraphTaskI31TEnqueueUniqueRenderCommandTypeIZN26FLandscapeMobileRenderDataD1EvE15InitCommandNameZNS1_D1EvEUlR24FRHICommandListImmediateE_EE10CreateTaskEPK6TArrayI12TRefCountPtrI11FGraphEventE16TInlineAllocatorILj4E17FDefaultAllocatorEEN13ENamedThreads4TypeE"),
            "TGraphTask<TEnqueueUniqueRenderCommandType<FLandscapeMobileRenderData::~FLandscapeMobileRenderData()::InitCommandName, FLandscapeMobileRenderData::~FLandscapeMobileRenderData()::'lambda'(FRHICommandListImmediate&)> >::CreateTask(TArray<TRefCountPtr<FGraphEvent>, TInlineAllocator<4u, FDefaultAllocator> > const*, ENamedThreads::Type)"
        );
        assert_eq!(
            demangle_symbol("_Z1fN1A1BE1CNS0_D1Ev"),
            "f(A::B, C, A::B::~B, void)"
        );
        assert_eq!(
            demangle_symbol("_Z1fN1A1BE1CNS0_C1Ev"),
            "f(A::B, C, A::B::B, void)"
        );
        assert_eq!(
            demangle_symbol("_Z1fN1A1BE1XI1BENS0_D1Ev"),
            "f(A::B, X<B>, A::B::~B, void)"
        );
        assert_eq!(demangle_symbol("_Z1f1AND1Ev"), "f(A, ~A, void)");
        assert_eq!(demangle_symbol("_ZND1Ev"), "_ZND1Ev");
        // Operators do not update the last parsed name.
        assert_eq!(
            demangle_symbol("_Z1fN1A1BEplNS0_D1Ev"),
            "f(A::B, operator+, A::B::~B, void)"
        );
        // `operator<<` / `operator<` take a space before template args;
        // `operator>>` / `operator<=` do not (real libUE4.so names).
        assert_eq!(demangle_symbol("_ZlsIiEvv"), "void operator<<<int>()");
        assert_eq!(demangle_symbol("_ZrsIiEvv"), "void operator>><int>()");
        assert_eq!(demangle_symbol("_ZltIiEvv"), "void operator<<int>()");
        assert_eq!(demangle_symbol("_ZleIiEvv"), "void operator<=<int>()");
        assert_eq!(
            demangle_symbol("_ZStlsISt11char_traitsIcEERSt13basic_ostreamIcT_ES5_PKc"),
            "std::basic_ostream<char, std::char_traits<char> >& std::operator<<<std::char_traits<char> >(std::basic_ostream<char, std::char_traits<char> >&, char const*)"
        );
        assert_eq!(
            demangle_symbol("_ZlsI16FPerPlatformBoolbL5EName3EEvN18FStructuredArchive5FSlotER20TPerPlatformPropertyIT_T0_XT1_EE"),
            "void operator<<<FPerPlatformBool, bool, (EName)3>(FStructuredArchive::FSlot, TPerPlatformProperty<FPerPlatformBool, bool, (EName)3>&)"
        );
        // Multi-dimensional arrays keep every dimension (real libUE4.so).
        assert_eq!(
            demangle_symbol("_Z33ProcessSerializedInlineShaderMapsP18UMaterialInterfaceR6TArrayI17FMaterialResource17FDefaultAllocatorERA3_A4_PS2_"),
            "ProcessSerializedInlineShaderMaps(UMaterialInterface*, TArray<FMaterialResource, FDefaultAllocator>&, FMaterialResource* (&) [3][4])"
        );
        assert_eq!(demangle_symbol("_Z1fA3_A4_i"), "f(int [3][4])");
        assert_eq!(demangle_symbol("_Z1fA3_A4_Pi"), "f(int* [3][4])");
        // A template-id containing an array is not itself an array.
        assert_eq!(demangle_symbol("_Z1f1AIA3_iE"), "f(A<int [3]>)");
        assert_eq!(demangle_symbol("_Z1fP1AIA3_iE"), "f(A<int [3]>*)");
        // Reference collapsing must not mistake a template argument's
        // declarator for the outer type's (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZN4TSetI6TTupleIJ7FString20FFormatArgumentValueEE15FLocKeyMapFuncsIS2_E20FDefaultSetAllocatorE7EmplaceI16TPairInitializerIRA15_KDsO5FTextEEE13FSetElementIdOT_Pb"),
            "FSetElementId TSet<TTuple<FString, FFormatArgumentValue>, FLocKeyMapFuncs<FFormatArgumentValue>, FDefaultSetAllocator>::Emplace<TPairInitializer<char16_t const (&) [15], FText&&> >(TPairInitializer<char16_t const (&) [15], FText&&>&&, bool*)"
        );
    }
    #[test]
    fn c2_sr_stray_e_template_id_substitution_rollback() {
        // A stray `E` after a template-id type in `sr` suppresses that
        // template-id's name/full-id substitution pushes (only the pushes
        // from inside its arguments survive). Real libUE4.so cases.
        assert_eq!(
            demangle_symbol("_Z13DestructItemsI17FHandleToCmdIndexEN9TEnableIfIXntsr24TIsTriviallyDestructibleIT_EE5ValueEvE4TypeEPS2_i"),
            "TEnableIf<!TIsTriviallyDestructible<FHandleToCmdIndex>::Value, void>::Type DestructItems<FHandleToCmdIndex>(FHandleToCmdIndex*, int)"
        );
        assert_eq!(
            demangle_symbol("_Z13DestructItemsI27FGameplayTagQueryExpressionEN9TEnableIfIXntsr24TIsTriviallyDestructibleIT_EE5ValueEvE4TypeEPS2_i"),
            "TEnableIf<!TIsTriviallyDestructible<FGameplayTagQueryExpression>::Value, void>::Type DestructItems<FGameplayTagQueryExpression>(FGameplayTagQueryExpression*, int)"
        );
        // Without the stray `E`, the template-id pushes its name and full-id.
        assert_eq!(
            demangle_symbol("_ZN1N1fI1AEE1CIXntsr1AIT_E1bEES3_i"),
            "C<!A<A>::b> N::f<A>(A, int)"
        );
        assert_eq!(
            demangle_symbol("_ZN1N1fI1AEE1CIXntsr1AIT_E1bEES5_i"),
            "C<!A<A>::b> N::f<A>(A<A>, int)"
        );
        // With the stray `E`, only the `T_` resolution push survives.
        assert_eq!(
            demangle_symbol("_ZN1N1fI1AEE1CIXntsr1AIT_EE1bEES3_i"),
            "C<!A<A>::b> N::f<A>(A, int)"
        );
        assert_eq!(
            demangle_symbol("_ZN1N1fI1AEE1CIXntsr1AIT_EE1bEES4_i"),
            "C<!A<A>::b> N::f<A>(C<!A<A>::b>, int)"
        );
        // A stray `E` after a non-template-id type is rejected by `c++filt`.
        assert_eq!(
            demangle_symbol("_ZN1N1fI1AEE1CIXsr1AEE1bEES_i"),
            "_ZN1N1fI1AEE1CIXsr1AEE1bEES_i"
        );
        assert_eq!(
            demangle_symbol("_Z1fIXsrN1A1BEE1bEEvv"),
            "_Z1fIXsrN1A1BEE1bEEvv"
        );
        assert_eq!(
            demangle_symbol("_Z1fIXsrK1AIiEE1bEEvv"),
            "_Z1fIXsrK1AIiEE1bEEvv"
        );
        // `@plt` / clone suffixes are preserved like `c++filt` prints them.
        assert_eq!(
            demangle_symbol("_ZSt9terminatev@plt"),
            "std::terminate()@plt"
        );
        assert_eq!(demangle_symbol("_Z1fv.part.0"), "f() [clone .part.0]");
        assert_eq!(demangle_symbol("_Z1fv.cold"), "f() [clone .cold]");
    }
    #[test]
    fn c2_substitution_template_id_prefix_push() {
        // A template-id built on a substitution is a proper-prefix
        // candidate (real libUE4.so): `SB_` is the `T0_` resolution
        // `TBaseDelegate<void>`, not the full nested name.
        assert_eq!(
            demangle_symbol("_ZN7SButton10FArguments9OnClickedI21SNotificationItemImpl13TBaseDelegateIvJEEEERS0_PT_NS3_I6FReplyJEE24TSPMethodDelegate_OneVarIS6_T0_E10FMethodPtrESB_"),
            "SButton::FArguments& SButton::FArguments::OnClicked<SNotificationItemImpl, TBaseDelegate<void> >(SNotificationItemImpl*, TBaseDelegate<FReply>::TSPMethodDelegate_OneVar<SNotificationItemImpl, TBaseDelegate<void> >::FMethodPtr, TBaseDelegate<void>)"
        );
        // A bare substitution component is still never re-added.
        assert_eq!(demangle_symbol("_Z1fN1A1BES_S_"), "f(A::B, A, A)");
        assert_eq!(demangle_symbol("_Z1f1AS_IiES0_"), "f(A, A<int>, A<int>)");
    }
    #[test]
    fn c2_templated_ctor_and_template_param_as_template_name() {
        // Guard variable prefix (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZGVZN17TMobileBasePassPSI22TUniformLightMapPolicyIL19ELightMapPolicyType17EEL13EOutputFormat1ELb1ELi3EE24ShouldCompilePermutationE15EShaderPlatformPK9FMaterialPK18FVertexFactoryTypeE29MobileSkyLightPermutationCVar"),
            "guard variable for TMobileBasePassPS<TUniformLightMapPolicy<(ELightMapPolicyType)17>, (EOutputFormat)1, true, 3>::ShouldCompilePermutation(EShaderPlatform, FMaterial const*, FVertexFactoryType const*)::MobileSkyLightPermutationCVar"
        );
        assert_eq!(
            demangle_symbol("_ZGVN30TGPUSkinAPEXClothVertexFactoryILb1EE10StaticTypeE"),
            "guard variable for TGPUSkinAPEXClothVertexFactory<true>::StaticType"
        );
        // Templated constructor (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZN10TAttributeIPK11FSlateBrushEC2IS2_EERKT_"),
            "TAttribute<FSlateBrush const*>::TAttribute<FSlateBrush const*>(FSlateBrush const* const&)"
        );
        // Template parameter as a template name (real libUE4.so).
        assert_eq!(demangle_symbol("_Z1fI1AET_IiEi"), "A<int> f<A>(int)");
        assert_eq!(
            demangle_symbol("_ZN17ITypedUMGListViewIP7UObjectE17ConstructListViewI9SListView9UListViewEE10TSharedRefIT_IS1_EL7ESPMode1EEPT0_RK6TArrayIS1_17FDefaultAllocatorEbN14ESelectionMode4TypeEb18EConsumeMouseWheelb"),
            "TSharedRef<SListView<UObject*>, (ESPMode)1> ITypedUMGListView<UObject*>::ConstructListView<SListView, UListView>(UListView*, TArray<UObject*, FDefaultAllocator> const&, bool, ESelectionMode::Type, bool, EConsumeMouseWheel, bool)"
        );
        // Long template-argument lists (TStaticBlendState has 63 args).
        assert_eq!(
            demangle_symbol("_ZN15TStaticStateRHII17TStaticBlendStateIL15EColorWriteMask15EL15EBlendOperation0EL12EBlendFactor0ELS3_1ELS2_0ELS3_0ELS3_1ELS1_15ELS2_0ELS3_4ELS3_5ELS2_0ELS3_0ELS3_5ELS1_15ELS2_0ELS3_0ELS3_1ELS2_0ELS3_0ELS3_1ELS1_15ELS2_0ELS3_1ELS3_1ELS2_0ELS3_1ELS3_1ELS1_15ELS2_0ELS3_1ELS3_0ELS2_0ELS3_1ELS3_0ELS1_15ELS2_0ELS3_1ELS3_0ELS2_0ELS3_1ELS3_0ELS1_15ELS2_0ELS3_1ELS3_0ELS2_0ELS3_1ELS3_0EE12TRefCountPtrI14FRHIBlendStateEPS6_E6GetRHIEv"),
            "TStaticStateRHI<TStaticBlendState<(EColorWriteMask)15, (EBlendOperation)0, (EBlendFactor)0, (EBlendFactor)1, (EBlendOperation)0, (EBlendFactor)0, (EBlendFactor)1, (EColorWriteMask)15, (EBlendOperation)0, (EBlendFactor)4, (EBlendFactor)5, (EBlendOperation)0, (EBlendFactor)0, (EBlendFactor)5, (EColorWriteMask)15, (EBlendOperation)0, (EBlendFactor)0, (EBlendFactor)1, (EBlendOperation)0, (EBlendFactor)0, (EBlendFactor)1, (EColorWriteMask)15, (EBlendOperation)0, (EBlendFactor)1, (EBlendFactor)1, (EBlendOperation)0, (EBlendFactor)1, (EBlendFactor)1, (EColorWriteMask)15, (EBlendOperation)0, (EBlendFactor)1, (EBlendFactor)0, (EBlendOperation)0, (EBlendFactor)1, (EBlendFactor)0, (EColorWriteMask)15, (EBlendOperation)0, (EBlendFactor)1, (EBlendFactor)0, (EBlendOperation)0, (EBlendFactor)1, (EBlendFactor)0, (EColorWriteMask)15, (EBlendOperation)0, (EBlendFactor)1, (EBlendFactor)0, (EBlendOperation)0, (EBlendFactor)1, (EBlendFactor)0>, TRefCountPtr<FRHIBlendState>, FRHIBlendState*>::GetRHI()"
        );
    }
    #[test]
    fn c2_pack_expansion_and_construction_vtable() {
        // Construction vtable (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZTC25FBSPSurfaceStaticLighting0_22FStaticLightingMapping"),
            "construction vtable for FStaticLightingMapping-in-FBSPSurfaceStaticLighting"
        );
        // Pack expansion: empty pack (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZN13TBaseDelegateI14ECheckBoxStateJEE8CreateSPI15SMenuEntryBlockJEEES1_PT_N14TMemFunPtrTypeILb1ES4_FS0_DpT0_EE4TypeES8_"),
            "TBaseDelegate<ECheckBoxState> TBaseDelegate<ECheckBoxState>::CreateSP<SMenuEntryBlock>(SMenuEntryBlock*, TMemFunPtrType<true, SMenuEntryBlock, ECheckBoxState ()>::Type)"
        );
        // Pack expansion: multi-element pack with rvalue refs (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZSt11make_sharedIN3gpg28AndroidNearbyConnectionsImpl20SendMessageOperationEJSt10shared_ptrIS1_ERKSt6vectorISsSaISsEERKS5_IhSaIhEEbEES3_IT_EDpOT0_"),
            "std::shared_ptr<gpg::AndroidNearbyConnectionsImpl::SendMessageOperation> std::make_shared<gpg::AndroidNearbyConnectionsImpl::SendMessageOperation, std::shared_ptr<gpg::AndroidNearbyConnectionsImpl>, std::vector<std::string, std::allocator<std::string> > const&, std::vector<unsigned char, std::allocator<unsigned char> > const&, bool>(std::shared_ptr<gpg::AndroidNearbyConnectionsImpl>&&, std::vector<std::string, std::allocator<std::string> > const&, std::vector<unsigned char, std::allocator<unsigned char> > const&, bool&&)"
        );
        // Pack expansion: single type prints as `(type)...`.
        assert_eq!(
            demangle_symbol("_ZN1N1fI1AEEvFvDpT_ES_i"),
            "void N::f<A>(void ((A)...), N, int)"
        );
        // Pack expansion inside a template-id (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZN3gpg23InternalizeUserCallbackIJlRKNS_18ConnectionResponseEEEENS_16InternalCallbackIJDpT_EEERKSt8functionIFvS8_IFvvEEEES8_IFvS6_EE"),
            "gpg::InternalCallback<long, gpg::ConnectionResponse const&> gpg::InternalizeUserCallback<long, gpg::ConnectionResponse const&>(std::function<void (std::function<void ()>)> const&, std::function<void (long, gpg::ConnectionResponse const&)>)"
        );
        // Reference to a pointer-to-member-function (`::*&`, real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZNSt12__shared_ptrIN3gpg23MemberFunctionOperationINS0_14GamesOperationEEELN9__gnu_cxx12_Lock_policyE2EEC2ISaIS3_EJRSt10shared_ptrIS2_ERMS2_FbmEEEESt19_Sp_make_shared_tagRKT_DpOT0_"),
            "std::__shared_ptr<gpg::MemberFunctionOperation<gpg::GamesOperation>, (__gnu_cxx::_Lock_policy)2>::__shared_ptr<std::allocator<gpg::MemberFunctionOperation<gpg::GamesOperation> >, std::shared_ptr<gpg::GamesOperation>&, bool (gpg::GamesOperation::*&)(unsigned long)>(std::_Sp_make_shared_tag, std::allocator<gpg::MemberFunctionOperation<gpg::GamesOperation> > const&, std::shared_ptr<gpg::GamesOperation>&, bool (gpg::GamesOperation::*&)(unsigned long))"
        );
    }
    #[test]
    fn c2_operators_unnamed_type_and_array_template_dim() {
        // Compound-assignment operators (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZNK5TDeclI14SHorizontalBoxN12RequiredArgs14T0RequiredArgsEElSERKNS0_10FArgumentsE"),
            "TDecl<SHorizontalBox, RequiredArgs::T0RequiredArgs>::operator<<=(SHorizontalBox::FArguments const&) const"
        );
        // Templated operator name is a substitution candidate (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZeqI5APawnS0_14FWeakObjectPtrEbRK14TWeakObjectPtrIT_T1_ERKS2_IT0_S4_E"),
            "bool operator==<APawn, APawn, FWeakObjectPtr>(TWeakObjectPtr<APawn, FWeakObjectPtr> const&, TWeakObjectPtr<APawn, FWeakObjectPtr> const&)"
        );
        // Unnamed type as a nested-name component (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZN3gpg27TurnBasedMultiplayerManager24TurnBasedMatchesResponseUt_C2EOS2_"),
            "gpg::TurnBasedMultiplayerManager::TurnBasedMatchesResponse::'unnamed'::(gpg::TurnBasedMultiplayerManager::TurnBasedMatchesResponse::'unnamed'&&)"
        );
        // Constructor after a std substitution takes the substitution's last
        // component (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZNSsC1ERKSs"),
            "std::string::string(std::string const&)"
        );
        // C4/D4 constructor and destructor codes (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZTSZN3gpg25MessageListenerHelperImplC4EPNS_16IMessageListenerEEUllRKSsE0_"),
            "typeinfo name for gpg::MessageListenerHelperImpl::MessageListenerHelperImpl(gpg::IMessageListener*)::'lambda0'(long, std::string const&)"
        );
        // Array dimension from a template parameter (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZN15CsvParser_Tests8CheckRowILj1EEEbRK6TArrayIPKDs17FDefaultAllocatorERAT__K7FStringiP19FAutomationTestBase"),
            "bool CsvParser_Tests::CheckRow<1u>(TArray<char16_t const*, FDefaultAllocator> const&, FString const (&) [1u], int, FAutomationTestBase*)"
        );
        // Builtin extended types (verified against llvm-cxxfilt).
        assert_eq!(demangle_symbol("_ZTIPe"), "typeinfo for long double*");
        assert_eq!(
            demangle_symbol("_ZNSt6__ndk18to_charsEPcS0_eNS_12chars_formatE"),
            "std::__ndk1::to_chars(char*, char*, long double, std::__ndk1::chars_format)"
        );
        assert_eq!(demangle_symbol("_Z1fngoz"), "f(__int128, __float128, unsigned __int128, ...)");
        assert_eq!(demangle_symbol("_ZTSPDh"), "typeinfo name for half*");
        assert_eq!(
            demangle_symbol("_ZNSt6__ndk17codecvtIDsDu9mbstate_tED0Ev"),
            "std::__ndk1::codecvt<char16_t, char8_t, mbstate_t>::~codecvt()"
        );
        // Local-name `L` markers are dropped (verified against llvm-cxxfilt).
        assert_eq!(demangle_symbol("_ZL5cause"), "cause");
        assert_eq!(
            demangle_symbol("_ZL28demangling_terminate_handlerv"),
            "demangling_terminate_handler()"
        );
        assert_eq!(
            demangle_symbol("_ZN9libunwindL24findUnwindSectionsByPhdrEP12dl_phdr_infojPv"),
            "libunwind::findUnwindSectionsByPhdr(dl_phdr_info*, unsigned int, void*)"
        );
        assert_eq!(
            demangle_symbol("_ZN10__cxxabiv112_GLOBAL__N_126throw_bad_array_new_lengthEv"),
            "__cxxabiv1::(anonymous namespace)::throw_bad_array_new_length()"
        );
        assert_eq!(
            demangle_symbol("_ZL5cause.llvm.12345"),
            "cause (.llvm.12345)"
        );
        // ABI tags print after the name, before template arguments.
        assert_eq!(
            demangle_symbol("_ZNSt6__ndk127__insertion_sort_incompleteB8ne210000INS_17_ClassicAlgPolicyENS_6ranges4lessEPcEEbT1_S5_T0_"),
            "bool std::__ndk1::__insertion_sort_incomplete[abi:ne210000]<std::__ndk1::_ClassicAlgPolicy, std::__ndk1::ranges::less, char*>(char*, char*, std::__ndk1::ranges::less)"
        );
        // `T_` in a later SFINAE argument resolves to earlier siblings;
        // the `Tn<enable_if<...>::type>` chunk contributes no argument.
        assert_eq!(
            demangle_symbol("_ZNSt6__ndk119__to_chars_integralB8ne210000ImTnNS_9enable_ifIXntsr9is_signedIT_EE5valueEiE4typeELi0EEENS_17__to_chars_resultEPcS6_S2_i"),
            "std::__ndk1::__to_chars_result std::__ndk1::__to_chars_integral[abi:ne210000]<unsigned long, 0>(char*, char*, unsigned long, int)"
        );
        // Debug: report parse position for the two remaining ndk_cxx
        // failures (removed once fixed).
        use super::types::Parser;
        for raw in [
            "_ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendB8ne210000IPKcTnNS_9enable_ifIXsr31__has_forward_iterator_categoryIT_EE5valueEiE4typeELi0EEERS5_SA_SA_",
            "_ZZSt18make_exception_ptrB8ne210000INSt6__ndk112future_errorEESt13exception_ptrT_ENUlPvE_8__invokeES4_",
        ] {
            let mut scratch = super::DemangleScratch::default();
            scratch.subs.clear();
            let bytes = raw.as_bytes();
            let mut p = Parser {
                buf: bytes,
                pos: 2,
                subs: &mut scratch.subs,
                depth: 0,
                tpl_stack: Vec::new(),
                last_name: None,
                base_name: None,
                args_frames: Vec::new(),
            };
            let r = p.parse_encoding();
            eprintln!(
                "DBG {} ok={} pos={} len={} rest={:?} result={:?}",
                raw,
                r.is_some(),
                p.pos,
                bytes.len(),
                &raw[p.pos..],
                r
            );
        }
        // Local name in a template function keeps the return type.
        assert_eq!(
            demangle_symbol("_ZZNSt6__ndk112_GLOBAL__N_14makeINS_7collateIcEEJjEEERT_DpT0_E3buf"),
            "std::__ndk1::collate<char>& std::__ndk1::(anonymous namespace)::make<std::__ndk1::collate<char>, unsigned int>(unsigned int)::buf"
        );
    }
